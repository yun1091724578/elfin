//! Resilient journal directory indexing. List ordering and last saved session are separate facts.
//!
//! Individual corrupt `.jsonl` files, canonical filename mismatches, or lock-contended entries
//! are isolated and skipped (with diagnostic warnings recorded) so `list`, `count`, and
//! `evict_idle` remain available for all healthy sessions, while direct `load(session_id)` still
//! fails explicitly with [`SessionStoreError::Corrupt`].

use super::codec::{
    encode_session_filename, map_io_err, read_header_session_id, validate_session_id,
};
use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::{acquire_exclusive_lock_bounded, BoundedLockOutcome};
use corin::core::sync::Mutex;
use corin::core::CancelToken;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

/// Bounded per-file lock timeout during directory scans so a single stalled session lock never
/// blocks `list`, `count`, or `evict_idle` indefinitely.
pub(crate) const SCAN_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RECORDED_SCAN_WARNINGS: usize = 64;

/// Non-fatal diagnostics captured during resilient session directory scans without writing raw
/// `eprintln!` lines (preserving TUI raw mode).
#[derive(Default)]
pub(crate) struct ScanDiagnostics {
    skipped_corrupt: AtomicU64,
    skipped_locked: AtomicU64,
    warnings: Mutex<Vec<String>>,
}

impl ScanDiagnostics {
    pub(crate) fn record_report(&self, report: &ScanReport) {
        if report.skipped_corrupt > 0 {
            self.skipped_corrupt
                .fetch_add(report.skipped_corrupt as u64, Ordering::Relaxed);
        }
        if report.skipped_locked > 0 {
            self.skipped_locked
                .fetch_add(report.skipped_locked as u64, Ordering::Relaxed);
        }
        if !report.warnings.is_empty() {
            let mut guard = self.warnings.lock();
            for msg in &report.warnings {
                if guard.len() >= MAX_RECORDED_SCAN_WARNINGS {
                    guard.remove(0);
                }
                guard.push(msg.clone());
            }
        }
    }

    pub(crate) fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock())
    }

    pub(crate) fn skipped_corrupt_count(&self) -> u64 {
        self.skipped_corrupt.load(Ordering::Relaxed)
    }

    pub(crate) fn skipped_locked_count(&self) -> u64 {
        self.skipped_locked.load(Ordering::Relaxed)
    }
}

pub(crate) struct ScanReport {
    pub(crate) entries: Vec<(String, PathBuf, SystemTime, u64)>,
    pub(crate) skipped_corrupt: usize,
    pub(crate) skipped_locked: usize,
    pub(crate) warnings: Vec<String>,
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_RECORDED_SCAN_WARNINGS {
        warnings.push(msg);
    }
}

pub(crate) fn scan_session_entries_with_timeout(
    data_dir: &Path,
    lock_timeout: Duration,
    cancel: &CancelToken,
) -> SessionStoreResult<ScanReport> {
    if cancel.is_cancelled() {
        return Err(SessionStoreError::Cancelled(
            "session directory scan cancelled".to_string(),
        ));
    }
    let read_dir = std::fs::read_dir(data_dir)
        .map_err(|e| map_io_err("read session data_dir", data_dir, e))?;
    let mut entries = Vec::new();
    let mut skipped_corrupt = 0usize;
    let mut skipped_locked = 0usize;
    let mut warnings = Vec::new();

    for entry in read_dir {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session directory scan cancelled".to_string(),
            ));
        }
        let entry = entry.map_err(|e| map_io_err("iterate session data_dir", data_dir, e))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("sess_") || !name.ends_with(".jsonl") {
            continue;
        }
        let Some(stem) = name.strip_suffix(".jsonl") else {
            continue;
        };
        let lock_path = data_dir.join(format!("{stem}.lock"));
        let lock = match acquire_exclusive_lock_bounded(&lock_path, lock_timeout, cancel) {
            Ok(BoundedLockOutcome::Acquired(guard)) => guard,
            Ok(BoundedLockOutcome::TimedOut) => {
                skipped_locked += 1;
                push_warning(
                    &mut warnings,
                    format!(
                        "skipped session `{}` during directory scan: timed out after {}ms acquiring lock `{}`",
                        path.display(),
                        lock_timeout.as_millis(),
                        lock_path.display()
                    ),
                );
                continue;
            }
            Err(SessionStoreError::Cancelled(msg)) => {
                return Err(SessionStoreError::Cancelled(msg));
            }
            Err(err) => {
                skipped_corrupt += 1;
                push_warning(
                    &mut warnings,
                    format!(
                        "skipped session `{}` during directory scan: {err}",
                        path.display()
                    ),
                );
                continue;
            }
        };

        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                lock.release_and_prune_if_unused(&path);
                continue;
            }
            Err(e) => {
                skipped_corrupt += 1;
                push_warning(
                    &mut warnings,
                    format!(
                        "skipped session `{}` during directory scan: stat failed: {e}",
                        path.display()
                    ),
                );
                lock.release_and_prune_if_unused(&path);
                continue;
            }
        };
        if !meta.is_file() {
            skipped_corrupt += 1;
            push_warning(
                &mut warnings,
                format!(
                    "skipped session `{}` during directory scan: not a regular file",
                    path.display()
                ),
            );
            drop(lock);
            continue;
        }
        if meta.len() == 0 {
            drop(lock);
            continue;
        }
        let sid = match read_header_session_id(&path) {
            Ok(Some(id)) => id,
            Ok(None) => {
                lock.release_and_prune_if_unused(&path);
                continue;
            }
            Err(SessionStoreError::Cancelled(msg)) => {
                drop(lock);
                return Err(SessionStoreError::Cancelled(msg));
            }
            Err(err) => {
                skipped_corrupt += 1;
                push_warning(
                    &mut warnings,
                    format!(
                        "skipped corrupt session `{}` during directory scan: {err}",
                        path.display()
                    ),
                );
                lock.release_and_prune_if_unused(&path);
                continue;
            }
        };
        if let Err(err) = validate_session_id(&sid) {
            skipped_corrupt += 1;
            push_warning(
                &mut warnings,
                format!(
                    "skipped corrupt session `{}` during directory scan: invalid header session_id: {err}",
                    path.display()
                ),
            );
            lock.release_and_prune_if_unused(&path);
            continue;
        }
        if encode_session_filename(&sid) != name {
            skipped_corrupt += 1;
            push_warning(
                &mut warnings,
                format!(
                    "skipped corrupt session `{}` during directory scan: header session_id `{sid}` does not match canonical filename `{}`",
                    path.display(),
                    encode_session_filename(&sid)
                ),
            );
            lock.release_and_prune_if_unused(&path);
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        entries.push((sid, path, mtime, meta.len()));
        drop(lock);
    }

    Ok(ScanReport {
        entries,
        skipped_corrupt,
        skipped_locked,
        warnings,
    })
}

pub(crate) fn scan_session_entries(
    data_dir: &Path,
    diagnostics: &ScanDiagnostics,
    cancel: &CancelToken,
) -> SessionStoreResult<Vec<(String, PathBuf, SystemTime, u64)>> {
    let report = scan_session_entries_with_timeout(data_dir, SCAN_LOCK_TIMEOUT, cancel)?;
    diagnostics.record_report(&report);
    Ok(report.entries)
}

pub(crate) fn list(
    data_dir: &Path,
    diagnostics: &ScanDiagnostics,
    cancel: &CancelToken,
) -> SessionStoreResult<elfin_ir::SessionListResponse> {
    let entries = scan_session_entries(data_dir, diagnostics, cancel)?;
    let latest = entries
        .iter()
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)))
        .map(|entry| entry.0.clone());
    let mut session_ids: Vec<_> = entries.into_iter().map(|e| e.0).collect();
    session_ids.sort();
    Ok(elfin_ir::SessionListResponse {
        session_ids,
        latest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonl::codec::encode_session_lock_filename;
    use crate::lock::acquire_exclusive_lock;
    use std::time::UNIX_EPOCH;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "elfin_session_index_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_skips_lock_timeout_and_corrupt_entries_while_returning_healthy_sessions() {
        let dir = temp_dir("bounded_lock");
        let ok_id = "healthy-one";
        let locked_id = "held-lock";
        let ok_path = dir.join(encode_session_filename(ok_id));
        let locked_path = dir.join(encode_session_filename(locked_id));
        let corrupt_path = dir.join("sess_broken.jsonl");

        std::fs::write(
            &ok_path,
            format!("{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{ok_id}\"}}\n"),
        )
        .unwrap();
        std::fs::write(
            &locked_path,
            format!("{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{locked_id}\"}}\n"),
        )
        .unwrap();
        std::fs::write(&corrupt_path, b"not valid jsonl").unwrap();

        let lock_path = dir.join(encode_session_lock_filename(locked_id));
        let _held = acquire_exclusive_lock(&lock_path, &CancelToken::new()).unwrap();

        let report =
            scan_session_entries_with_timeout(&dir, Duration::from_millis(40), &CancelToken::new())
                .expect("scan must tolerate held lock and corrupt file");

        let found_ids: Vec<String> = report.entries.into_iter().map(|e| e.0).collect();
        assert_eq!(found_ids, vec![ok_id.to_string()]);
        assert_eq!(report.skipped_locked, 1);
        assert_eq!(report.skipped_corrupt, 1);
        assert_eq!(report.warnings.len(), 2);

        drop(_held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_respects_pre_cancelled_token() {
        let dir = temp_dir("cancel");
        let cancel = CancelToken::new();
        cancel.cancel();
        let err = match scan_session_entries_with_timeout(&dir, Duration::from_secs(1), &cancel) {
            Ok(_) => panic!("cancelled scan must fail"),
            Err(e) => e,
        };
        assert!(matches!(err, SessionStoreError::Cancelled(_)), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
