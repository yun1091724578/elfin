//! Session-isolated, bounded background process management (`proc_start`, `proc_poll`, `proc_kill`).
//!
//! Shares the single pinned subprocess launcher, controlled environment allowlist, and
//! temp-file output capture in `shell::platform`, ensuring:
//! - Every background child is attached to a [`ManagedChild`] (Windows Job Object / Unix process
//!   group) so `proc_kill`, `App::close()` (`ctx.effect` disposer), or `Drop` always reaps the
//!   entire OS process tree with zero orphans;
//! - Per-session isolation (a session cannot poll or kill another session's `proc_id`);
//! - Bounded process counts (`MAX_BG_PROCS_PER_SESSION`, `MAX_BG_PROCS_TOTAL`) and bounded
//!   incremental output reads with cooperative `CancelToken` support during `proc_poll(wait_ms)`.

use super::platform::{
    build_invocation_command, decode_shell_bytes, disk_safety_cap_bytes, format_partial_streams,
    launch_managed_shell, read_delta_chunk_with_eof, resolve_shell_cwd, resolve_shell_program,
    temp_files_total_bytes, validate_shell_invocation, ShellInvocation, TempOutputFiles,
};
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::sandbox::WorkspaceSandbox;
use corin::core::sync::Mutex;
use corin::core::{run_blocking_io, BlockingError, CancelToken};
use corin_process::ManagedChild;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_BG_PROCS_PER_SESSION: usize = 8;
const MAX_BG_PROCS_TOTAL: usize = 32;
const MAX_POLL_WAIT_MS: u64 = 10_000;
const POLL_STEP: Duration = Duration::from_millis(25);

fn session_key(session_id: Option<&str>) -> String {
    session_id.unwrap_or("").to_string()
}

struct BgProcessEntry {
    seq: u64,
    session_key: String,
    cwd_display: String,
    shell_program: &'static str,
    started_at: Instant,
    exited_at: Option<Instant>,
    exit_code: Option<i32>,
    child: Option<ManagedChild>,
    temp_files: TempOutputFiles,
    stdout_offset: u64,
    stderr_offset: u64,
    /// Set when the output supervisor killed this process for exceeding the disk safety cap.
    disk_cap_exceeded: bool,
}

impl BgProcessEntry {
    /// Non-blocking status refresh via `ManagedChild::try_wait`.
    fn refresh_status(&mut self) {
        if self.exit_code.is_some() {
            return;
        }
        if let Some(child) = self.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                self.exit_code = Some(status.code().unwrap_or(-1));
                self.exited_at = Some(Instant::now());
            }
        }
    }

    fn is_running(&self) -> bool {
        self.exit_code.is_none()
    }

    fn duration_ms(&self) -> u64 {
        let end = self.exited_at.unwrap_or_else(Instant::now);
        end.saturating_duration_since(self.started_at).as_millis() as u64
    }
}

#[derive(Default)]
struct BgRegistryState {
    procs: HashMap<String, BgProcessEntry>,
    pending_by_session: HashMap<String, usize>,
    pending_total: usize,
}

/// Session-scoped registry of managed background processes owned by [`crate::service::ToolsService`].
#[derive(Default)]
pub(crate) struct BackgroundProcessRegistry {
    next_id: AtomicU64,
    state: Mutex<BgRegistryState>,
}

/// RAII reservation holding a pending capacity slot across an offloaded subprocess spawn.
///
/// If dropped without calling [`SlotReservation::commit`], the pending slot is automatically
/// released so concurrent `proc_start` calls can neither exceed caps nor leak capacity.
struct SlotReservation {
    registry: Arc<BackgroundProcessRegistry>,
    session_key: String,
    committed: bool,
}

impl SlotReservation {
    fn commit(mut self, entry: BgProcessEntry) -> String {
        let id = format!("proc_{}", entry.seq);
        let mut guard = self.registry.state.lock();
        release_pending_locked(&mut guard, &self.session_key);
        guard.procs.insert(id.clone(), entry);
        self.committed = true;
        id
    }
}

impl Drop for SlotReservation {
    fn drop(&mut self) {
        if !self.committed {
            let mut guard = self.registry.state.lock();
            release_pending_locked(&mut guard, &self.session_key);
        }
    }
}

fn release_pending_locked(state: &mut BgRegistryState, sess: &str) {
    state.pending_total = state.pending_total.saturating_sub(1);
    if let Some(cnt) = state.pending_by_session.get_mut(sess) {
        if *cnt <= 1 {
            state.pending_by_session.remove(sess);
        } else {
            *cnt -= 1;
        }
    }
}

impl BackgroundProcessRegistry {
    /// Terminate and reap all remaining background processes.
    ///
    /// Performs blocking OS process-tree termination; async callers should invoke this inside
    /// `corin::core::run_blocking_io`.
    pub(crate) fn shutdown_all(&self) {
        self.shutdown_matching(|_| true);
    }

    pub(crate) fn release_session(&self, id: &str) {
        self.shutdown_matching(|owner| crate::ownership::belongs_to(owner, id));
    }

    fn shutdown_matching(&self, matches: impl Fn(&str) -> bool) {
        let entries: Vec<_> = {
            let mut guard = self.state.lock();
            let keys: Vec<_> = guard
                .procs
                .iter()
                .filter(|(_, entry)| matches(&entry.session_key))
                .map(|(key, _)| key.clone())
                .collect();
            keys.into_iter()
                .filter_map(|key| guard.procs.remove(&key))
                .collect()
        };
        for mut entry in entries {
            if let Some(mut child) = entry.child.take() {
                child.terminate_and_reap();
            }
            // `entry.temp_files` drops here after the child is terminated.
        }
    }

    /// Atomically reserve a capacity slot for `sess`, moving any evicted already-exited entries
    /// out of the registry so the caller can drop their temp files inside `run_blocking_io`
    /// (never while holding the mutex or on an async Tokio worker thread).
    fn reserve_slot(
        self: &Arc<Self>,
        sess: &str,
    ) -> Result<(SlotReservation, Vec<BgProcessEntry>), String> {
        let mut evicted = Vec::new();
        let mut guard = self.state.lock();
        for entry in guard.procs.values_mut() {
            entry.refresh_status();
        }

        let session_pending = guard.pending_by_session.get(sess).copied().unwrap_or(0);
        // First evict oldest exited entries if the session is at cap.
        while guard
            .procs
            .values()
            .filter(|e| e.session_key == sess)
            .count()
            + session_pending
            >= MAX_BG_PROCS_PER_SESSION
        {
            let oldest_exited = guard
                .procs
                .iter()
                .filter(|(_, e)| e.session_key == sess && !e.is_running())
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone());
            match oldest_exited {
                Some(k) => {
                    if let Some(entry) = guard.procs.remove(&k) {
                        evicted.push(entry);
                    }
                }
                None => {
                    return Err(format!(
                        "background process limit reached for this session (max {MAX_BG_PROCS_PER_SESSION} active); call proc_kill on an existing process first"
                    ));
                }
            }
        }

        // Next evict oldest exited entries globally if total cap is reached.
        while guard.procs.len() + guard.pending_total >= MAX_BG_PROCS_TOTAL {
            let oldest_exited = guard
                .procs
                .iter()
                .filter(|(_, e)| !e.is_running())
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone());
            match oldest_exited {
                Some(k) => {
                    if let Some(entry) = guard.procs.remove(&k) {
                        evicted.push(entry);
                    }
                }
                None => {
                    return Err(format!(
                        "global background process limit reached (max {MAX_BG_PROCS_TOTAL} active); call proc_kill on an existing process first"
                    ));
                }
            }
        }

        guard.pending_total += 1;
        *guard
            .pending_by_session
            .entry(sess.to_string())
            .or_insert(0) += 1;
        Ok((
            SlotReservation {
                registry: Arc::clone(self),
                session_key: sess.to_string(),
                committed: false,
            },
            evicted,
        ))
    }

    fn next_seq(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Enforce the per-process output disk cap for every running background process, regardless of
    /// whether anyone is polling it. Offending processes are terminated (whole tree) and marked so
    /// the next `proc_poll` reports `disk_cap_exceeded`. Returns the number of processes killed.
    ///
    /// Performs blocking file `stat` and process-tree termination; async callers must invoke this
    /// inside `corin::core::run_blocking_io`. Never holds the registry lock across I/O.
    pub(crate) fn enforce_output_caps(&self, max_disk_bytes: u64) -> usize {
        let candidates: Vec<(String, PathBuf, PathBuf)> = {
            let mut guard = self.state.lock();
            guard
                .procs
                .iter_mut()
                .filter_map(|(id, entry)| {
                    entry.refresh_status();
                    (entry.is_running() && entry.child.is_some()).then(|| {
                        (
                            id.clone(),
                            entry.temp_files.stdout_path.clone(),
                            entry.temp_files.stderr_path.clone(),
                        )
                    })
                })
                .collect()
        };
        let mut killed = 0usize;
        for (id, out_path, err_path) in candidates {
            if temp_files_total_bytes(&out_path, &err_path) <= max_disk_bytes {
                continue;
            }
            let child = {
                let mut guard = self.state.lock();
                guard.procs.get_mut(&id).and_then(|entry| {
                    entry.disk_cap_exceeded = true;
                    entry.child.take()
                })
            };
            if let Some(mut child) = child {
                child.terminate_and_reap();
                killed += 1;
            }
            let mut guard = self.state.lock();
            if let Some(entry) = guard.procs.get_mut(&id) {
                if entry.exit_code.is_none() {
                    entry.exit_code = Some(-1);
                    entry.exited_at = Some(Instant::now());
                }
            }
        }
        killed
    }
}

/// Interval at which background output caps are enforced independently of `proc_poll`.
pub(crate) const OUTPUT_SUPERVISOR_INTERVAL: Duration = Duration::from_millis(250);

impl BackgroundProcessRegistry {
    /// Cheap lock-only check so the supervisor skips blocking I/O when nothing is running.
    pub(crate) fn has_running(&self) -> bool {
        self.state
            .lock()
            .procs
            .values()
            .any(|entry| entry.exit_code.is_none() && entry.child.is_some())
    }

    /// [`Self::enforce_output_caps`] using the same disk cap `proc_poll` reports.
    pub(crate) fn enforce_output_caps_for(&self, max_shell_output_bytes: usize) -> usize {
        self.enforce_output_caps(disk_safety_cap_bytes(max_shell_output_bytes))
    }
}

impl Drop for BackgroundProcessRegistry {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

pub(crate) fn proc_start_spec(cfg: &ToolsPluginConfig) -> ToolSpec {
    let shell_name = resolve_shell_program(cfg);
    ToolSpec::serial(ToolDefinition {
        name: "proc_start".to_string(),
        description: format!(
            "Start a managed background process using `{shell_name}` (for dev servers, watchers, or long-running test suites). Returns a `proc_id` to inspect via `proc_poll` and stop via `proc_kill`."
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command line, or a single executable name/path when argv is provided."
                },
                "argv": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional direct execution arguments (executable in command, never repeated in argv; bypasses shell quoting)."
                },
                "cwd": {
                    "type": "string",
                    "description": "Optional working directory inside the workspace (default: workspace root)."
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
    .with_usage_hint(
        "Use proc_start / proc_poll / proc_kill for long-running dev servers or watchers instead of blocking shell.",
    )
}

pub(crate) fn proc_poll_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "proc_poll".to_string(),
        description: "Poll a background process started with `proc_start`, returning its running/exit status and any newly produced stdout/stderr since the last poll.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "proc_id": {
                    "type": "string",
                    "description": "Process handle returned by `proc_start` (e.g. `proc_1`)."
                },
                "wait_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_POLL_WAIT_MS,
                    "description": "Optional milliseconds to wait for new output or process exit (default: 0, max: 10000)."
                },
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional maximum combined stdout/stderr bytes to read in this poll."
                }
            },
            "required": ["proc_id"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_source("builtin")
}

pub(crate) fn proc_kill_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "proc_kill".to_string(),
        description: "Terminate a background process (and its entire OS process tree) started with `proc_start`, returning any final unread output.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "proc_id": {
                    "type": "string",
                    "description": "Process handle returned by `proc_start` (e.g. `proc_1`)."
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
    command: String,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcPollArgs {
    proc_id: String,
    #[serde(default)]
    wait_ms: u64,
    #[serde(default, alias = "max_bytes")]
    max_output_bytes: Option<usize>,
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
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "invalid proc_start arguments: {e}"
            )));
        }
    };
    let (spawn_cmd, shell_prog) = match validate_shell_invocation(
        "proc_start",
        cfg,
        &parsed.command,
        parsed.argv.as_deref(),
        &parsed.env,
    ) {
        Ok(v) => v,
        Err(msg) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg)),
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
    let cwd_arg = parsed.cwd;
    let spawn_argv = parsed.argv;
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
            out_file,
            err_file,
        );
        let child = launch_managed_shell(&mut cmd)
            .map_err(|e| format!("failed to spawn background process: {e}"))?;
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

    let seq = registry.next_seq();
    let entry = BgProcessEntry {
        seq,
        session_key: sess,
        cwd_display: cwd_rel.clone(),
        shell_program: shell_prog,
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
            stdout_bytes: None,
            stderr_bytes: None,
            has_more_output: false,
            disk_cap_exceeded: false,
        }),
    )
}

struct PollSnapshot {
    running: bool,
    exit_code: Option<i32>,
    duration_ms: u64,
    cwd_rel: String,
    shell_prog: &'static str,
    out_path: PathBuf,
    out_off: u64,
    err_path: PathBuf,
    err_off: u64,
    disk_cap_exceeded: bool,
}

pub(crate) async fn exec_proc_poll(
    cfg: &ToolsPluginConfig,
    registry: &Arc<BackgroundProcessRegistry>,
    session_id: Option<&str>,
    args: Value,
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
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "invalid proc_poll arguments: {e}"
            )));
        }
    };
    let sess = session_key(session_id);
    let wait_ms = parsed.wait_ms.min(MAX_POLL_WAIT_MS);
    let max_bytes = parsed
        .max_output_bytes
        .unwrap_or(cfg.max_shell_output_bytes)
        .clamp(1, cfg.max_shell_output_bytes);
    let deadline = Instant::now() + Duration::from_millis(wait_ms);

    loop {
        if cancel.is_cancelled() {
            return ToolExecOutcome::Cancelled {
                certainty: "not_executed",
                message: "proc_poll cancelled".to_string(),
            };
        }

        // Snapshot status and file paths/offsets under the lock without doing file I/O while locked.
        let snapshot: Result<PollSnapshot, String> = {
            let mut guard = registry.state.lock();
            match guard.procs.get_mut(&parsed.proc_id) {
                Some(entry) if entry.session_key == sess => {
                    entry.refresh_status();
                    Ok(PollSnapshot {
                        running: entry.is_running(),
                        exit_code: entry.exit_code,
                        duration_ms: entry.duration_ms(),
                        cwd_rel: entry.cwd_display.clone(),
                        shell_prog: entry.shell_program,
                        out_path: entry.temp_files.stdout_path.clone(),
                        out_off: entry.stdout_offset,
                        err_path: entry.temp_files.stderr_path.clone(),
                        err_off: entry.stderr_offset,
                        disk_cap_exceeded: entry.disk_cap_exceeded,
                    })
                }
                _ => Err(format!("background process `{}` not found", parsed.proc_id)),
            }
        };

        let PollSnapshot {
            running,
            exit_code,
            duration_ms,
            cwd_rel,
            shell_prog,
            out_path,
            out_off,
            err_path,
            err_off,
            disk_cap_exceeded: killed_by_supervisor,
        } = match snapshot {
            Ok(s) => s,
            Err(msg) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(msg)),
        };

        let max_disk_bytes = disk_safety_cap_bytes(cfg.max_shell_output_bytes);
        let (
            new_out_off,
            out_bytes,
            new_err_off,
            err_bytes,
            unread_out_after,
            unread_err_after,
            exceeded_disk_cap,
        ) = match run_blocking_io(cancel.clone(), move |_| {
            let total_disk = temp_files_total_bytes(&out_path, &err_path);
            let at_eof = !running;
            let pre_out_len = std::fs::metadata(&out_path)
                .map(|m| m.len())
                .unwrap_or(out_off);
            let pre_err_len = std::fs::metadata(&err_path)
                .map(|m| m.len())
                .unwrap_or(err_off);
            let (out_budget, err_budget) = split_dual_stream_budget(
                max_bytes,
                pre_out_len.saturating_sub(out_off),
                pre_err_len.saturating_sub(err_off),
            );
            let (o_off, o_bytes) =
                read_delta_chunk_with_eof(&out_path, out_off, out_budget, at_eof);
            let (e_off, e_bytes) =
                read_delta_chunk_with_eof(&err_path, err_off, err_budget, at_eof);
            let out_len = std::fs::metadata(&out_path)
                .map(|m| m.len())
                .unwrap_or(o_off);
            let err_len = std::fs::metadata(&err_path)
                .map(|m| m.len())
                .unwrap_or(e_off);
            (
                o_off,
                o_bytes,
                e_off,
                e_bytes,
                out_len.saturating_sub(o_off),
                err_len.saturating_sub(e_off),
                killed_by_supervisor || total_disk > max_disk_bytes,
            )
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
        let has_more = unread_out_after > 0 || unread_err_after > 0;

        if exceeded_disk_cap {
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
            let stdout_str = decode_shell_bytes(&out_bytes);
            let stderr_str = decode_shell_bytes(&err_bytes);
            return ToolExecOutcome::Completed(
                ToolExecutionOutput::err_text(format!(
                    "[background process `{}` output exceeded disk safety cap ({max_disk_bytes} bytes); process killed]\n{}",
                    parsed.proc_id,
                    format_partial_streams(&stdout_str, &stderr_str)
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
                    stdout_bytes: None,
                    stderr_bytes: None,
                    has_more_output: false,
                    disk_cap_exceeded: true,
                }),
            );
        }

        let got_output = !out_bytes.is_empty() || !err_bytes.is_empty();
        if got_output || !running || Instant::now() >= deadline {
            if got_output {
                let mut guard = registry.state.lock();
                if let Some(entry) = guard.procs.get_mut(&parsed.proc_id) {
                    if entry.session_key == sess {
                        entry.stdout_offset = entry.stdout_offset.max(new_out_off);
                        entry.stderr_offset = entry.stderr_offset.max(new_err_off);
                    }
                }
            }
            let stdout_str = decode_shell_bytes(&out_bytes);
            let stderr_str = decode_shell_bytes(&err_bytes);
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
            let mut body = if stdout_str.is_empty() && stderr_str.is_empty() {
                format!("{header}\n(no new output)")
            } else {
                format!(
                    "{header}\n{}",
                    format_partial_streams(&stdout_str, &stderr_str)
                )
            };
            if has_more {
                body.push_str(&format!(
                    "\n[more unread output remaining: stdout +{unread_out_after}B, stderr +{unread_err_after}B; call proc_poll again]"
                ));
            }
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
                    stdout_bytes: Some(out_bytes.len()),
                    stderr_bytes: Some(err_bytes.len()),
                    has_more_output: has_more,
                    disk_cap_exceeded: false,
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
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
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
            stdout_bytes: None,
            stderr_bytes: None,
            has_more_output: truncated,
            disk_cap_exceeded: false,
        },
    ))
}

fn split_dual_stream_budget(total: usize, unread_out: u64, unread_err: u64) -> (usize, usize) {
    if unread_out == 0 {
        return (0, total);
    }
    if unread_err == 0 {
        return (total, 0);
    }
    let half = total / 2;
    let out_need = usize::try_from(unread_out).unwrap_or(usize::MAX);
    let err_need = usize::try_from(unread_err).unwrap_or(usize::MAX);
    if out_need < half {
        (out_need, total.saturating_sub(out_need))
    } else if err_need < half {
        (total.saturating_sub(err_need), err_need)
    } else {
        (half, total.saturating_sub(half))
    }
}
