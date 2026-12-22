//! Session-isolated, bounded background process management (`proc_start`, `proc_poll`, `proc_kill`).
//!
//! Shares the single pinned subprocess launcher, controlled environment allowlist, and
//! temp-file output capture in `shell::platform`, ensuring:
//! - Every background child is attached to a [`corin_process::ManagedChild`] (Windows Job Object /
//!   Unix process group) so `proc_kill`, `App::close()` (`ctx.effect` disposer), or `Drop` always
//!   reaps the entire OS process tree with zero orphans;
//! - Per-session isolation (a session cannot poll or kill another session's `proc_id`);
//! - Bounded process counts and bounded incremental or wait-for-exit output reads with cooperative
//!   `CancelToken` support.

mod poll;
mod state;

pub(crate) use poll::{exec_proc_poll, proc_poll_spec};
pub(crate) use state::{BackgroundProcessRegistry, OUTPUT_SUPERVISOR_INTERVAL};

use super::command::{
    build_invocation_command, normalize_shell_command_and_argv, resolve_shell_cwd,
    resolve_shell_program, validate_shell_invocation, ShellInvocation,
};
use super::platform::{
    decode_shell_bytes, format_partial_streams, read_delta_chunk_with_eof, TempOutputFiles,
};
use super::sandbox_seam::{launch_shell_with_boundary, ShellExecutionBoundary, ShellStdio};
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::sandbox::WorkspaceSandbox;
use corin::core::{run_blocking_io, BlockingError, CancelToken};
use corin_process::ManagedChild;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use state::{session_key, split_dual_stream_budget, BgProcessEntry};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

pub(crate) fn proc_start_spec(cfg: &ToolsPluginConfig) -> ToolSpec {
    let shell_name = resolve_shell_program(cfg);
    ToolSpec::serial(ToolDefinition {
        name: "proc_start".to_string(),
        description: format!(
            "Start a managed background process (`{shell_name}` or direct argv). Returns `proc_id` for `proc_poll`/`proc_kill`."
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command line, or executable name/path when argv is set."
                },
                "argv": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Direct exec args (executable in command, never repeated in argv)."
                },
                "cwd": {
                    "type": "string",
                    "description": "Workspace working directory (default: root)."
                },
                "env": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Per-call env overrides (protected loader/auth vars blocked)."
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
    .with_usage_hint(
        "Use proc_start / proc_poll(wait_for_exit: true) / proc_kill for long-running dev servers or watchers instead of blocking shell.",
    )
}

pub(crate) fn proc_kill_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "proc_kill".to_string(),
        description:
            "Terminate a background process tree started by `proc_start` and return unread output."
                .to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "proc_id": {
                    "type": "string",
                    "description": "Handle from `proc_start` (e.g. `proc_1`)."
                }
            },
            "required": ["proc_id"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_destructive(true)
    .with_source("builtin")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcStartArgs {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcKillArgs {
    proc_id: String,
}

pub(crate) async fn exec_proc_start(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    registry: &Arc<BackgroundProcessRegistry>,
    shell_sandbox: Option<&ShellExecutionBoundary>,
    session_id: Option<&str>,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    if !cfg.enable_shell {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "proc_start is disabled because shell tool is disabled by workspace configuration",
        ));
    }
    let parsed: ProcStartArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                "invalid proc_start arguments: {e}"
            )));
        }
    };
    let (raw_command, spawn_argv) =
        match normalize_shell_command_and_argv("proc_start", parsed.command, parsed.argv) {
            Ok(pair) => pair,
            Err(msg) => {
                return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(msg));
            }
        };
    let (spawn_cmd, shell_prog) = match validate_shell_invocation(
        "proc_start",
        cfg,
        &raw_command,
        spawn_argv.as_deref(),
        &parsed.env,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(msg));
        }
    };

    let sess = session_key(session_id);
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "proc_start cancelled before spawn".to_string(),
        };
    }

    let (reservation, evicted) = match registry.reserve_slot(&sess) {
        Ok(pair) => pair,
        Err(msg) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg)),
    };
    if !evicted.is_empty() {
        // Always drop evicted temp files on the blocking I/O pool even if `cancel` fires before spawn.
        let _ = run_blocking_io(CancelToken::new(), move |_| drop(evicted)).await;
    }

    let sandbox_owned = sandbox.clone();
    let shell_sandbox_owned = shell_sandbox.cloned();
    let cwd_arg = parsed.cwd;
    let spawn_cfg = cfg.clone();
    let spawn_env = parsed.env;

    let (temp_files, child, cwd_rel) = match run_blocking_io(cancel.clone(), move |_| {
        let (spawn_cwd, cwd_rel) = resolve_shell_cwd(&sandbox_owned, cwd_arg.as_deref())?;
        let (temp_files, out_file, err_file) = TempOutputFiles::create()
            .map_err(|e| format!("failed creating background process temp files: {e}"))?;
        let mut cmd = build_invocation_command(
            ShellInvocation {
                command: &spawn_cmd,
                argv: spawn_argv.as_deref(),
                cwd: &spawn_cwd,
                env: &spawn_env,
            },
            &spawn_cfg,
        );
        let stdio = ShellStdio {
            stdin: None,
            stdout: out_file,
            stderr: err_file,
        };
        let display_exe = elfin_ir::redact_secrets_in_text(&spawn_cmd);
        let child = launch_shell_with_boundary(&mut cmd, stdio, shell_sandbox_owned.as_ref())
            .map_err(|e| format!("failed to spawn background process `{display_exe}`: {e}"))?;
        Ok::<_, String>((temp_files, child, cwd_rel))
    })
    .await
    {
        Ok(Ok(triple)) => triple,
        Ok(Err(msg)) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg)),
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

    let cmd_preview = state::format_command_preview(&raw_command);
    let seq = registry.next_seq();
    let entry = BgProcessEntry {
        seq,
        session_key: sess,
        cwd_display: cwd_rel.clone(),
        shell_program: shell_prog,
        command_preview: cmd_preview.clone(),
        started_at: Instant::now(),
        exited_at: None,
        exit_code: None,
        child: Some(child),
        temp_files,
        stdout_offset: 0,
        stderr_offset: 0,
        disk_cap_exceeded: false,
    };
    let proc_id = reservation.commit(entry);

    ToolExecOutcome::Completed(
        ToolExecutionOutput::ok_text(format!(
            "started background process `{proc_id}` (shell={shell_prog}, cwd={cwd_rel})"
        ))
        .with_details(&ToolResultDetails::BackgroundProcess {
            proc_id,
            running: true,
            killed: false,
            was_running: None,
            exit_code: None,
            duration_ms: None,
            cwd: Some(cwd_rel),
            shell_program: Some(shell_prog.to_string()),
            command_preview: (!cmd_preview.is_empty()).then_some(cmd_preview),
            stdout_bytes: None,
            stderr_bytes: None,
            has_more_output: false,
            truncated: false,
            disk_cap_exceeded: false,
            test_signal: None,
            promoted_from_shell: false,
        }),
    )
}

pub(crate) struct ForegroundShellHandoff {
    pub(crate) session_id: Option<String>,
    pub(crate) cwd_display: String,
    pub(crate) shell_program: &'static str,
    pub(crate) raw_command: String,
    pub(crate) started_at: Instant,
    pub(crate) child: ManagedChild,
    pub(crate) temp_files: TempOutputFiles,
    pub(crate) max_output_bytes: usize,
}

pub(crate) struct AdoptedBgShell {
    pub(crate) proc_id: String,
    pub(crate) duration_ms: u64,
    pub(crate) stdout_text: String,
    pub(crate) stderr_text: String,
    pub(crate) stdout_bytes: usize,
    pub(crate) stderr_bytes: usize,
    pub(crate) has_more_output: bool,
    pub(crate) command_preview: String,
    pub(crate) cwd_display: String,
    pub(crate) shell_program: &'static str,
}

/// Adopt an already-running foreground `shell` process into [`BackgroundProcessRegistry`] upon
/// foreground timeout, preserving its running OS process tree, temp output files, and already
/// emitted stdout/stderr without killing or restarting the command.
///
/// If the session or global background process capacity is full, returns the child and temp files
/// back to the caller so the caller can terminate them cleanly.
pub(crate) async fn adopt_foreground_shell(
    registry: &Arc<BackgroundProcessRegistry>,
    handoff: ForegroundShellHandoff,
) -> Result<AdoptedBgShell, Box<(ManagedChild, TempOutputFiles, String)>> {
    let sess = session_key(handoff.session_id.as_deref());
    let (reservation, evicted) = match registry.reserve_slot(&sess) {
        Ok(pair) => pair,
        Err(msg) => return Err(Box::new((handoff.child, handoff.temp_files, msg))),
    };
    if !evicted.is_empty() {
        let _ = run_blocking_io(CancelToken::new(), move |_| drop(evicted)).await;
    }

    let out_path = handoff.temp_files.stdout_path.clone();
    let err_path = handoff.temp_files.stderr_path.clone();
    let max_bytes = handoff.max_output_bytes;
    let (new_out_off, out_text, out_bytes_len, new_err_off, err_text, err_bytes_len, has_more) =
        run_blocking_io(CancelToken::new(), move |_| {
            let unread_out = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
            let unread_err = std::fs::metadata(&err_path).map(|m| m.len()).unwrap_or(0);
            let (out_budget, err_budget) =
                split_dual_stream_budget(max_bytes, unread_out, unread_err);
            let (o_off, o_bytes) = read_delta_chunk_with_eof(&out_path, 0, out_budget, false);
            let (e_off, e_bytes) = read_delta_chunk_with_eof(&err_path, 0, err_budget, false);
            let out_len_after = std::fs::metadata(&out_path)
                .map(|m| m.len())
                .unwrap_or(o_off);
            let err_len_after = std::fs::metadata(&err_path)
                .map(|m| m.len())
                .unwrap_or(e_off);
            let has_more = out_len_after > o_off || err_len_after > e_off;
            let o_len = o_bytes.len();
            let e_len = e_bytes.len();
            (
                o_off,
                decode_shell_bytes(&o_bytes),
                o_len,
                e_off,
                decode_shell_bytes(&e_bytes),
                e_len,
                has_more,
            )
        })
        .await
        .unwrap_or_else(|_| (0, String::new(), 0, 0, String::new(), 0, false));

    let cmd_preview = state::format_command_preview(&handoff.raw_command);
    let seq = registry.next_seq();
    let entry = BgProcessEntry {
        seq,
        session_key: sess,
        cwd_display: handoff.cwd_display.clone(),
        shell_program: handoff.shell_program,
        command_preview: cmd_preview.clone(),
        started_at: handoff.started_at,
        exited_at: None,
        exit_code: None,
        child: Some(handoff.child),
        temp_files: handoff.temp_files,
        stdout_offset: new_out_off,
        stderr_offset: new_err_off,
        disk_cap_exceeded: false,
    };
    let duration_ms = entry.duration_ms();
    let proc_id = reservation.commit(entry);
    Ok(AdoptedBgShell {
        proc_id,
        duration_ms,
        stdout_text: out_text,
        stderr_text: err_text,
        stdout_bytes: out_bytes_len,
        stderr_bytes: err_bytes_len,
        has_more_output: has_more,
        command_preview: cmd_preview,
        cwd_display: handoff.cwd_display,
        shell_program: handoff.shell_program,
    })
}

pub(crate) async fn exec_proc_kill(
    cfg: &ToolsPluginConfig,
    registry: &Arc<BackgroundProcessRegistry>,
    session_id: Option<&str>,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    if !cfg.enable_shell {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "proc_kill is disabled because shell tool is disabled by workspace configuration",
        ));
    }
    let parsed: ProcKillArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                "invalid proc_kill arguments: {e}"
            )));
        }
    };
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "proc_kill cancelled before execution".to_string(),
        };
    }

    let sess = session_key(session_id);
    let mut entry = {
        let mut guard = registry.state.lock();
        let owned = guard
            .procs
            .get(&parsed.proc_id)
            .is_some_and(|e| e.session_key == sess);
        if !owned {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "background process `{}` not found",
                parsed.proc_id
            )));
        }
        let Some(entry) = guard.procs.remove(&parsed.proc_id) else {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "background process `{}` not found",
                parsed.proc_id
            )));
        };
        entry
    };

    entry.refresh_status();
    let was_running = entry.is_running();
    let exit_code = entry.exit_code;
    let duration_ms = entry.duration_ms();
    let max_bytes = cfg.max_shell_output_bytes;

    // Termination and final output drain MUST finish even if the caller's token cancels mid-kill.
    let (stdout_str, stderr_str, truncated) = match run_blocking_io(CancelToken::new(), move |_| {
        if let Some(mut child) = entry.child.take() {
            if was_running {
                child.terminate_and_reap();
            }
        }
        let unread_out = std::fs::metadata(&entry.temp_files.stdout_path)
            .map(|m| m.len().saturating_sub(entry.stdout_offset))
            .unwrap_or(0);
        let unread_err = std::fs::metadata(&entry.temp_files.stderr_path)
            .map(|m| m.len().saturating_sub(entry.stderr_offset))
            .unwrap_or(0);
        let (out_budget, err_budget) = split_dual_stream_budget(max_bytes, unread_out, unread_err);
        let (out_text, out_trunc) = crate::shell::platform::read_bounded_file_from(
            &entry.temp_files.stdout_path,
            entry.stdout_offset,
            out_budget,
            false,
        );
        let (err_text, err_trunc) = crate::shell::platform::read_bounded_file_from(
            &entry.temp_files.stderr_path,
            entry.stderr_offset,
            err_budget,
            false,
        );
        // `entry.temp_files` drops here after the child is reaped and output is read.
        (out_text, err_text, out_trunc || err_trunc)
    })
    .await
    {
        Ok(triple) => triple,
        Err(
            BlockingError::Failed(m)
            | BlockingError::CancelledBeforeStart(m)
            | BlockingError::CancelledInFlight(m),
        ) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m));
        }
    };

    let header = if was_running {
        format!(
            "killed background process `{}` (duration_ms={duration_ms})",
            parsed.proc_id
        )
    } else {
        format!(
            "reaped already-exited background process `{}` (exit_code={}, duration_ms={duration_ms})",
            parsed.proc_id,
            exit_code.unwrap_or(-1)
        )
    };
    let body = if stdout_str.is_empty() && stderr_str.is_empty() {
        header
    } else {
        format!(
            "{header}\n{}",
            format_partial_streams(&stdout_str, &stderr_str)
        )
    };

    let cmd_preview = (!entry.command_preview.is_empty()).then(|| entry.command_preview.clone());
    ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(body).with_details(
        &ToolResultDetails::BackgroundProcess {
            proc_id: parsed.proc_id,
            running: false,
            killed: was_running,
            was_running: Some(was_running),
            exit_code,
            duration_ms: Some(duration_ms),
            cwd: None,
            shell_program: None,
            command_preview: cmd_preview,
            stdout_bytes: None,
            stderr_bytes: None,
            has_more_output: false,
            truncated,
            disk_cap_exceeded: false,
            test_signal: None,
            promoted_from_shell: false,
        },
    ))
}
