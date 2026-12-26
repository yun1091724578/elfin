//! Incremental and wait-for-exit polling (`proc_poll`) for managed background processes.

use super::super::platform::{
    decode_shell_bytes, disk_safety_cap_bytes, format_partial_streams, read_bounded_file_from,
    read_delta_chunk_with_eof, temp_files_total_bytes, wait_budget_ms,
};
use super::state::{session_key, split_dual_stream_budget, BackgroundProcessRegistry};
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use corin::core::{run_blocking_io, BlockingError, CancelToken};
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_POLL_WAIT_MS: u64 = 10_000;
const DEFAULT_WAIT_FOR_EXIT_MS: u64 = 90_000;
const POLL_STEP: Duration = Duration::from_millis(25);

fn max_wait_for_exit_ms(cfg: &ToolsPluginConfig) -> u64 {
    cfg.max_shell_timeout_ms
        .max(cfg.default_shell_timeout_ms)
        .max(1)
}

pub(crate) fn proc_poll_spec(cfg: &ToolsPluginConfig) -> ToolSpec {
    let max_wait = max_wait_for_exit_ms(cfg);
    let default_wait = DEFAULT_WAIT_FOR_EXIT_MS.min(max_wait);
    let max_inc = MAX_POLL_WAIT_MS.min(max_wait);
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "proc_poll".to_string(),
        description: "Poll a background process for status and newly produced stdout/stderr, or block until exit (`wait_for_exit: true`)."
            .to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "proc_id": {
                    "type": "string",
                    "description": "Handle from `proc_start` or an auto-backgrounded `shell` command (e.g. `proc_1`)."
                },
                "wait_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": max_wait,
                    "description": format!("Ms to wait (default: 0, max {max_inc} for incremental poll; default: {default_wait}, max {max_wait} when `wait_for_exit: true`).")
                },
                "wait_for_exit": {
                    "type": "boolean",
                    "description": "If true, block until the process exits or `wait_ms` elapses instead of waking on incremental progress output. May return running earlier to fit the caller deadline. Continue with the same proc_id."
                },
                "stdout_offset": {"type":"integer","minimum":0,"description":"Read stdout history at this raw byte offset, without waiting or advancing cursors. Only specified streams are read."},
                "stderr_offset": {"type":"integer","minimum":0,"description":"Read stderr history at this raw byte offset, without waiting or advancing cursors. Only specified streams are read."},
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Max combined stdout/stderr bytes to read (default 24 KiB, subject to configuration)."
                }
            },
            "required": ["proc_id"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_steer_interruptible(true)
    .with_source("builtin")
    .with_usage_hint(
        "Use `proc_poll` with `wait_for_exit: true` to wait cleanly for a background test or build to exit instead of polling repeatedly on progress output or sleeping in `shell`.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcPollArgs {
    proc_id: String,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    wait_for_exit: bool,
    #[serde(default, alias = "max_bytes")]
    max_output_bytes: Option<usize>,
    stdout_offset: Option<u64>,
    stderr_offset: Option<u64>,
}

impl ProcPollArgs {
    fn output_budget(&self, cap: usize) -> usize {
        self.max_output_bytes
            .unwrap_or(24 * 1024)
            .clamp(1, cap.max(1))
    }

    fn wait_budget(&self, timeout_ms: Option<u64>, max_wait_ms: u64) -> Duration {
        let cap = max_wait_ms.max(1);
        let requested = if self.wait_for_exit {
            self.wait_ms
                .unwrap_or(DEFAULT_WAIT_FOR_EXIT_MS.min(cap))
                .min(cap)
        } else {
            self.wait_ms.unwrap_or(0).min(MAX_POLL_WAIT_MS).min(cap)
        };
        let wait_ms = timeout_ms.map_or(requested, |ms| requested.min(wait_budget_ms(ms)));
        Duration::from_millis(wait_ms)
    }
}

struct PollSnapshot {
    running: bool,
    exit_code: Option<i32>,
    duration_ms: u64,
    cwd_rel: String,
    shell_prog: &'static str,
    command_preview: String,
    out_path: PathBuf,
    out_off: u64,
    err_path: PathBuf,
    err_off: u64,
    disk_cap_exceeded: bool,
}

struct ReadDrain {
    new_out_off: u64,
    out_text: String,
    out_bytes_len: usize,
    new_err_off: u64,
    err_text: String,
    err_bytes_len: usize,
    unread_out_after: u64,
    unread_err_after: u64,
    truncated_tail_mode: bool,
    exceeded_disk_cap: bool,
}

fn snapshot_proc(
    registry: &BackgroundProcessRegistry,
    proc_id: &str,
    sess: &str,
) -> Result<PollSnapshot, String> {
    let mut guard = registry.state.lock();
    match guard.procs.get_mut(proc_id) {
        Some(entry) if entry.session_key == sess => {
            entry.refresh_status();
            Ok(PollSnapshot {
                running: entry.is_running(),
                exit_code: entry.exit_code,
                duration_ms: entry.duration_ms(),
                cwd_rel: entry.cwd_display.clone(),
                shell_prog: entry.shell_program,
                command_preview: entry.command_preview.clone(),
                out_path: entry.temp_files.stdout_path.clone(),
                out_off: entry.stdout_offset,
                err_path: entry.temp_files.stderr_path.clone(),
                err_off: entry.stderr_offset,
                disk_cap_exceeded: entry.disk_cap_exceeded,
            })
        }
        _ => Err(format!("background process `{proc_id}` not found")),
    }
}

fn drain_unread_sync(
    snap: &PollSnapshot,
    max_bytes: usize,
    max_disk_bytes: u64,
    bounded_exit_drain: bool,
) -> ReadDrain {
    let total_disk = temp_files_total_bytes(&snap.out_path, &snap.err_path);
    let exceeded_disk_cap = snap.disk_cap_exceeded || total_disk > max_disk_bytes;
    let pre_out_len = std::fs::metadata(&snap.out_path)
        .map(|m| m.len())
        .unwrap_or(snap.out_off);
    let pre_err_len = std::fs::metadata(&snap.err_path)
        .map(|m| m.len())
        .unwrap_or(snap.err_off);
    let unread_out = pre_out_len.saturating_sub(snap.out_off);
    let unread_err = pre_err_len.saturating_sub(snap.err_off);
    let (out_budget, err_budget) = split_dual_stream_budget(max_bytes, unread_out, unread_err);

    if bounded_exit_drain
        && !exceeded_disk_cap
        && unread_out.saturating_add(unread_err) > max_bytes as u64
    {
        let (out_text, out_trunc) =
            read_bounded_file_from(&snap.out_path, snap.out_off, out_budget, false);
        let (err_text, err_trunc) =
            read_bounded_file_from(&snap.err_path, snap.err_off, err_budget, false);
        let out_bytes_len = out_text.len();
        let err_bytes_len = err_text.len();
        return ReadDrain {
            new_out_off: pre_out_len,
            out_text,
            out_bytes_len,
            new_err_off: pre_err_len,
            err_text,
            err_bytes_len,
            unread_out_after: 0,
            unread_err_after: 0,
            truncated_tail_mode: out_trunc || err_trunc,
            exceeded_disk_cap: false,
        };
    }

    let at_eof = !snap.running;
    let (o_off, o_bytes) =
        read_delta_chunk_with_eof(&snap.out_path, snap.out_off, out_budget, at_eof);
    let (e_off, e_bytes) =
        read_delta_chunk_with_eof(&snap.err_path, snap.err_off, err_budget, at_eof);
    let out_len = std::fs::metadata(&snap.out_path)
        .map(|m| m.len())
        .unwrap_or(o_off);
    let err_len = std::fs::metadata(&snap.err_path)
        .map(|m| m.len())
        .unwrap_or(e_off);
    let out_bytes_len = o_bytes.len();
    let err_bytes_len = e_bytes.len();
    ReadDrain {
        new_out_off: o_off,
        out_text: decode_shell_bytes(&o_bytes),
        out_bytes_len,
        new_err_off: e_off,
        err_text: decode_shell_bytes(&e_bytes),
        err_bytes_len,
        unread_out_after: out_len.saturating_sub(o_off),
        unread_err_after: err_len.saturating_sub(e_off),
        truncated_tail_mode: false,
        exceeded_disk_cap,
    }
}

fn read_history(
    snap: PollSnapshot,
    args: ProcPollArgs,
    budget: usize,
) -> std::io::Result<ToolExecutionOutput> {
    use std::io::{Read, Seek, SeekFrom};
    let mut streams = Vec::new();
    let mut remaining = [0; 2];
    for (i, (name, path, offset)) in [
        ("stdout", snap.out_path, args.stdout_offset),
        ("stderr", snap.err_path, args.stderr_offset),
    ]
    .into_iter()
    .enumerate()
    {
        if let Some(start) = offset {
            let file = std::fs::File::open(path)?;
            let total = file.metadata()?.len();
            let start = start.min(total);
            remaining[i] = total - start;
            streams.push((i, name, file, start, total));
        }
    }
    let (out, err) = split_dual_stream_budget(budget, remaining[0], remaining[1]);
    let mut text = format!("proc_id={} historical output (raw bytes)", args.proc_id);
    for (i, name, mut file, start, total) in streams {
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.take(remaining[i].min([out, err][i] as u64))
            .read_to_end(&mut bytes)?;
        let end = start + bytes.len() as u64;
        text.push_str(&format!(
            "\n--- {name} [{start}, {end}) / {total} ---\n{}",
            decode_shell_bytes(&bytes)
        ));
        if end < total {
            text.push_str(&format!("\n[continue with {name}_offset={end}]"));
        }
    }
    let mut output = ToolExecutionOutput::ok_text(text);
    output.metadata =
        Some(json!({"kind":"proc_poll_history","historical_poll":true,"proc_id":args.proc_id}));
    Ok(output)
}

pub(crate) async fn exec_proc_poll(
    cfg: &ToolsPluginConfig,
    registry: &Arc<BackgroundProcessRegistry>,
    session_id: Option<&str>,
    args: Value,
    timeout_ms: Option<u64>,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    if !cfg.enable_shell {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "proc_poll is disabled because shell tool is disabled by workspace configuration",
        ));
    }
    let parsed: ProcPollArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                "invalid proc_poll arguments: {e}"
            )));
        }
    };
    let sess = session_key(session_id);
    let max_wait = max_wait_for_exit_ms(cfg);
    let deadline = Instant::now() + parsed.wait_budget(timeout_ms, max_wait);
    let max_bytes = parsed.output_budget(cfg.max_shell_output_bytes);
    let max_disk_bytes = disk_safety_cap_bytes(cfg.max_shell_output_bytes);

    loop {
        if cancel.is_cancelled() {
            return ToolExecOutcome::Cancelled {
                certainty: "not_executed",
                message: "proc_poll cancelled".to_string(),
            };
        }

        let snap = match snapshot_proc(registry, &parsed.proc_id, &sess) {
            Ok(s) => s,
            Err(msg) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg)),
        };

        if parsed.stdout_offset.is_some() || parsed.stderr_offset.is_some() {
            return match run_blocking_io(cancel.clone(), move |_| {
                read_history(snap, parsed, max_bytes)
            })
            .await
            {
                Ok(Ok(out)) => ToolExecOutcome::Completed(out),
                Ok(Err(e)) => ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                    "cannot read process history: {e}"
                ))),
                Err(BlockingError::Failed(m)) => {
                    ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m))
                }
                Err(
                    BlockingError::CancelledBeforeStart(message)
                    | BlockingError::CancelledInFlight(message),
                ) => ToolExecOutcome::Cancelled {
                    certainty: "not_executed",
                    message,
                },
            };
        }

        // In `wait_for_exit` mode, never wake early on incremental output bytes; sleep cleanly
        // until exit, disk-cap trip, cancellation, or deadline.
        if parsed.wait_for_exit
            && snap.running
            && !snap.disk_cap_exceeded
            && Instant::now() < deadline
        {
            let out_p = snap.out_path.clone();
            let err_p = snap.err_path.clone();
            let disk_exceeded = match run_blocking_io(cancel.clone(), move |_| {
                temp_files_total_bytes(&out_p, &err_p) > max_disk_bytes
            })
            .await
            {
                Ok(exceeded) => exceeded,
                Err(
                    BlockingError::CancelledBeforeStart(m) | BlockingError::CancelledInFlight(m),
                ) => {
                    return ToolExecOutcome::Cancelled {
                        certainty: "not_executed",
                        message: m,
                    };
                }
                Err(BlockingError::Failed(m)) => {
                    return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m));
                }
            };
            if !disk_exceeded {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let step = remaining.min(POLL_STEP);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return ToolExecOutcome::Cancelled {
                            certainty: "not_executed",
                            message: "proc_poll cancelled while waiting".to_string(),
                        };
                    }
                    _ = tokio::time::sleep(step) => continue,
                }
            }
        }

        let offsets = (snap.out_off, snap.err_off);
        let running = snap.running;
        let exit_code = snap.exit_code;
        let duration_ms = snap.duration_ms;
        let cwd_rel = snap.cwd_rel.clone();
        let shell_prog = snap.shell_prog;
        let command_preview = snap.command_preview.clone();
        let bounded_exit_drain = parsed.wait_for_exit && !running;
        let drain = match run_blocking_io(cancel.clone(), move |_| {
            drain_unread_sync(&snap, max_bytes, max_disk_bytes, bounded_exit_drain)
        })
        .await
        {
            Ok(res) => res,
            Err(BlockingError::CancelledBeforeStart(m) | BlockingError::CancelledInFlight(m)) => {
                return ToolExecOutcome::Cancelled {
                    certainty: "not_executed",
                    message: m,
                };
            }
            Err(BlockingError::Failed(m)) => {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m));
            }
        };

        if drain.exceeded_disk_cap {
            let removed = {
                let mut guard = registry.state.lock();
                if guard
                    .procs
                    .get(&parsed.proc_id)
                    .is_some_and(|e| e.session_key == sess)
                {
                    guard.procs.remove(&parsed.proc_id)
                } else {
                    None
                }
            };
            if let Some(mut entry) = removed {
                let _ = run_blocking_io(CancelToken::new(), move |_| {
                    if let Some(mut child) = entry.child.take() {
                        child.terminate_and_reap();
                    }
                    drop(entry);
                })
                .await;
            }
            return ToolExecOutcome::Completed(
                ToolExecutionOutput::err_text(format!(
                    "[background process `{}` output exceeded disk safety cap ({max_disk_bytes} bytes); process killed]\n{}",
                    parsed.proc_id,
                    format_partial_streams(&drain.out_text, &drain.err_text)
                ))
                .with_details(&ToolResultDetails::BackgroundProcess {
                    proc_id: parsed.proc_id,
                    running: false,
                    killed: true,
                    was_running: None,
                    exit_code: None,
                    duration_ms: Some(duration_ms),
                    cwd: None,
                    shell_program: None,
                    command_preview: (!command_preview.is_empty()).then_some(command_preview),
                    stdout_bytes: None,
                    stderr_bytes: None,
                    has_more_output: false,
                    truncated: false,
                    disk_cap_exceeded: true,
                    test_signal: None,
                    promoted_from_shell: false,
                }),
            );
        }

        let got_output = drain.out_bytes_len > 0 || drain.err_bytes_len > 0;
        if parsed.wait_for_exit || got_output || !running || Instant::now() >= deadline {
            if got_output || drain.truncated_tail_mode {
                let mut guard = registry.state.lock();
                if let Some(entry) = guard.procs.get_mut(&parsed.proc_id) {
                    if entry.session_key == sess {
                        entry.stdout_offset = entry.stdout_offset.max(drain.new_out_off);
                        entry.stderr_offset = entry.stderr_offset.max(drain.new_err_off);
                    }
                }
            }
            let has_more = !drain.truncated_tail_mode
                && (drain.unread_out_after > 0 || drain.unread_err_after > 0);
            let truncated = drain.truncated_tail_mode;
            let header = match exit_code {
                Some(code) => format!(
                    "proc_id={} status=exited exit_code={} duration_ms={}",
                    parsed.proc_id, code, duration_ms
                ),
                None => format!(
                    "proc_id={} status=running duration_ms={}",
                    parsed.proc_id, duration_ms
                ),
            };
            let mut body = if drain.out_text.is_empty() && drain.err_text.is_empty() {
                format!("{header}\n(no new output)")
            } else {
                format!(
                    "{header}\n{}",
                    format_partial_streams(&drain.out_text, &drain.err_text)
                )
            };
            if !drain.truncated_tail_mode
                && (drain.unread_out_after > 0 || drain.unread_err_after > 0)
            {
                body.push_str(&format!(
                    "\n[more unread output remaining: stdout +{}B, stderr +{}B; call proc_poll again]",
                    drain.unread_out_after, drain.unread_err_after
                ));
            }
            if truncated || has_more {
                for (name, start, end, unread) in [
                    (
                        "stdout",
                        offsets.0,
                        drain.new_out_off,
                        drain.unread_out_after,
                    ),
                    (
                        "stderr",
                        offsets.1,
                        drain.new_err_off,
                        drain.unread_err_after,
                    ),
                ] {
                    let total = end + unread;
                    if unread > 0 || (truncated && end > start) {
                        let offset = if truncated { start } else { end };
                        body.push_str(&format!("\n[{name} total={total} bytes; replay with proc_poll {name}_offset={offset}]"));
                    }
                }
            }
            let test_signal = (!running)
                .then(|| crate::shell::diagnostics::observe(&drain.out_text, &drain.err_text))
                .flatten();
            return ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(body).with_details(
                &ToolResultDetails::BackgroundProcess {
                    proc_id: parsed.proc_id,
                    running,
                    killed: false,
                    was_running: None,
                    exit_code,
                    duration_ms: Some(duration_ms),
                    cwd: Some(cwd_rel),
                    shell_program: Some(shell_prog.to_string()),
                    command_preview: (!command_preview.is_empty()).then_some(command_preview),
                    stdout_bytes: Some(drain.out_bytes_len),
                    stderr_bytes: Some(drain.err_bytes_len),
                    has_more_output: has_more,
                    truncated,
                    disk_cap_exceeded: false,
                    test_signal,
                    promoted_from_shell: false,
                },
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = remaining.min(POLL_STEP);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return ToolExecOutcome::Cancelled {
                    certainty: "not_executed",
                    message: "proc_poll cancelled while waiting".to_string(),
                };
            }
            _ = tokio::time::sleep(step) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_poll_modes_leave_time_to_return_without_extending_a_shorter_wait() {
        let max_wait = 180_000;
        let mut args = ProcPollArgs {
            proc_id: "proc_1".into(),
            wait_ms: Some(60_000),
            wait_for_exit: true,
            max_output_bytes: None,
            stdout_offset: None,
            stderr_offset: None,
        };
        assert_eq!(args.output_budget(128 * 1024), 24 * 1024);
        assert_eq!(args.output_budget(128), 128);
        args.max_output_bytes = Some(48 * 1024);
        assert_eq!(args.output_budget(128 * 1024), 48 * 1024);
        assert_eq!(args.wait_budget(None, max_wait).as_millis(), 60_000);
        assert_eq!(args.wait_budget(Some(60_000), max_wait).as_millis(), 58_500);
        assert_eq!(args.wait_budget(Some(59_999), max_wait).as_millis(), 58_499);
        args.wait_ms = None;
        assert_eq!(args.wait_budget(None, max_wait).as_millis(), 90_000);
        assert_eq!(args.wait_budget(Some(60_000), max_wait).as_millis(), 58_500);
        args.wait_ms = Some(400_000);
        assert_eq!(
            args.wait_budget(None, max_wait).as_millis(),
            max_wait as u128
        );
        args.wait_ms = None;
        args.wait_for_exit = false;
        assert_eq!(args.wait_budget(Some(60_000), max_wait), Duration::ZERO);
        args.wait_ms = Some(15_000);
        assert_eq!(args.wait_budget(None, max_wait).as_millis(), 10_000);
        assert_eq!(args.wait_budget(Some(1_000), max_wait).as_millis(), 900);
        assert_eq!(args.wait_budget(Some(20), max_wait), Duration::ZERO);
    }
}
