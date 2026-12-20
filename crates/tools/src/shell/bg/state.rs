//! Shared session-isolated background process registry and state helpers.

use super::super::platform::{disk_safety_cap_bytes, temp_files_total_bytes, TempOutputFiles};
use corin::core::sync::Mutex;
use corin_process::ManagedChild;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_BG_PROCS_PER_SESSION: usize = 8;
const MAX_BG_PROCS_TOTAL: usize = 32;

/// Interval at which background output caps are enforced independently of `proc_poll`.
pub(crate) const OUTPUT_SUPERVISOR_INTERVAL: Duration = Duration::from_millis(250);

pub(super) fn session_key(session_id: Option<&str>) -> String {
    session_id.unwrap_or("").to_string()
}

pub(super) fn format_command_preview(raw: &str) -> String {
    let redacted = elfin_ir::redact_secrets_in_text(raw);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    let max_chars = 64;
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut out: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        out.push('…');
        out
    }
}

pub(super) struct BgProcessEntry {
    pub(super) seq: u64,
    pub(super) session_key: String,
    pub(super) cwd_display: String,
    pub(super) shell_program: &'static str,
    pub(super) command_preview: String,
    pub(super) started_at: Instant,
    pub(super) exited_at: Option<Instant>,
    pub(super) exit_code: Option<i32>,
    pub(super) child: Option<ManagedChild>,
    pub(super) temp_files: TempOutputFiles,
    pub(super) stdout_offset: u64,
    pub(super) stderr_offset: u64,
    /// Set when the output supervisor killed this process for exceeding the disk safety cap.
    pub(super) disk_cap_exceeded: bool,
}

impl BgProcessEntry {
    /// Non-blocking status refresh via `ManagedChild::try_wait`.
    pub(super) fn refresh_status(&mut self) {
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

    pub(super) fn is_running(&self) -> bool {
        self.exit_code.is_none()
    }

    pub(super) fn duration_ms(&self) -> u64 {
        let end = self.exited_at.unwrap_or_else(Instant::now);
        end.saturating_duration_since(self.started_at).as_millis() as u64
    }
}

#[derive(Default)]
pub(super) struct BgRegistryState {
    pub(super) procs: HashMap<String, BgProcessEntry>,
    pending_by_session: HashMap<String, usize>,
    pending_total: usize,
}

/// Session-scoped registry of managed background processes owned by [`crate::service::ToolsService`].
#[derive(Default)]
pub(crate) struct BackgroundProcessRegistry {
    next_id: AtomicU64,
    pub(super) state: Mutex<BgRegistryState>,
}

/// RAII reservation holding a pending capacity slot across an offloaded subprocess spawn.
///
/// If dropped without calling [`SlotReservation::commit`], the pending slot is automatically
/// released so concurrent `proc_start` calls can neither exceed caps nor leak capacity.
pub(super) struct SlotReservation {
    registry: Arc<BackgroundProcessRegistry>,
    session_key: String,
    committed: bool,
}

impl SlotReservation {
    pub(super) fn commit(mut self, entry: BgProcessEntry) -> String {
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
    pub(super) fn reserve_slot(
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

    pub(super) fn next_seq(&self) -> u64 {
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

pub(super) fn split_dual_stream_budget(
    total: usize,
    unread_out: u64,
    unread_err: u64,
) -> (usize, usize) {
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

#[cfg(test)]
mod tests {
    use super::format_command_preview;

    #[test]
    fn format_command_preview_redacts_collapses_and_truncates() {
        let preview = format_command_preview("  cargo\ttest\n  --all  ");
        assert_eq!(preview, "cargo test --all");

        let secret =
            format_command_preview("curl -H 'Authorization: Bearer sk-1234567890abcdef1234567890'");
        assert!(
            !secret.contains("sk-1234567890abcdef1234567890"),
            "{secret}"
        );

        let long = "x".repeat(100);
        let trunc = format_command_preview(&long);
        assert_eq!(trunc.chars().count(), 64);
        assert!(trunc.ends_with('…'), "{trunc}");
    }
}
