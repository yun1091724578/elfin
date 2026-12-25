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

    let mut summaries = Vec::with_capacity(entries.len());
    for (sid, path, mtime, _) in &entries {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session directory list cancelled".to_string(),
            ));
        }
        let updated_at_ms = mtime
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let (message_count, preview) = read_session_summary_bounded(path, cancel);
        summaries.push(elfin_ir::SessionSummary {
            session_id: sid.clone(),
            updated_at_ms,
            message_count,
            preview,
        });
    }
    summaries.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });

    let mut session_ids: Vec<_> = entries.into_iter().map(|e| e.0).collect();
    session_ids.sort();
    Ok(elfin_ir::SessionListResponse {
        session_ids,
        latest,
        summaries,
    })
}

const SUMMARY_PREVIEW_MAX_CHARS: usize = 72;
const SUMMARY_MAX_PARSE_LINE_BYTES: usize = 256 * 1024;
const SUMMARY_MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const SUMMARY_OVERSIZED_PREFIX_BYTES: usize = 512;

enum BoundedLine {
    Eof,
    Complete,
    OversizedPrefix,
}

/// Read at most `max_keep` bytes of one line into `out`, then discard any remainder up to `\n`
/// directly from the `BufRead` buffer so an adversarial multi-GB line without `\n` cannot OOM
/// the scanner. Complete lines (ending in `\n` or EOF within budget) are returned in full;
/// oversized lines populate `out` with a small UTF-8-safe prefix for cheap append counting.
fn read_bounded_line_or_skip<R: std::io::BufRead>(
    reader: &mut R,
    out: &mut String,
    max_keep: usize,
    total_bytes: &mut usize,
    max_total: usize,
) -> std::io::Result<BoundedLine> {
    out.clear();
    let remaining_total = max_total.saturating_sub(*total_bytes);
    if remaining_total == 0 {
        return Ok(BoundedLine::Eof);
    }
    let keep_budget = max_keep.min(remaining_total);
    let mut raw = Vec::new();
    let n = {
        use std::io::{BufRead, Read};
        reader
            .by_ref()
            .take(keep_budget as u64)
            .read_until(b'\n', &mut raw)?
    };
    if n == 0 {
        return Ok(BoundedLine::Eof);
    }
    *total_bytes = total_bytes.saturating_add(n);
    let hit_newline = raw.ends_with(b"\n");
    let at_eof = !hit_newline && reader.fill_buf()?.is_empty();
    if hit_newline || at_eof {
        if let Ok(s) = String::from_utf8(raw) {
            *out = s;
        }
        return Ok(BoundedLine::Complete);
    }
    let prefix_len = raw.len().min(SUMMARY_OVERSIZED_PREFIX_BYTES);
    *out = String::from_utf8_lossy(&raw[..prefix_len]).into_owned();
    // Drain the remainder of this oversized line directly from `reader`'s buffer without heap allocation.
    loop {
        if *total_bytes >= max_total {
            break;
        }
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let step = buf.len().min(max_total.saturating_sub(*total_bytes));
        if let Some(pos) = buf[..step].iter().position(|&b| b == b'\n') {
            let consume = pos + 1;
            reader.consume(consume);
            *total_bytes = total_bytes.saturating_add(consume);
            break;
        }
        reader.consume(step);
        *total_bytes = total_bytes.saturating_add(step);
    }
    Ok(BoundedLine::OversizedPrefix)
}

/// Best-effort bounded scan of one JSONL session file to extract message count and first user
/// prompt preview without materializing giant tool-output payloads in memory.
fn read_session_summary_bounded(path: &Path, cancel: &CancelToken) -> (usize, String) {
    let Ok(file) = std::fs::File::open(path) else {
        return (0, String::new());
    };
    let mut reader = std::io::BufReader::new(file);
    let mut message_count = 0usize;
    let mut preview = String::new();
    let mut total_bytes = 0usize;
    let mut line = String::new();

    loop {
        if cancel.is_cancelled() || total_bytes >= SUMMARY_MAX_TOTAL_BYTES {
            break;
        }
        let Ok(kind) = read_bounded_line_or_skip(
            &mut reader,
            &mut line,
            SUMMARY_MAX_PARSE_LINE_BYTES,
            &mut total_bytes,
            SUMMARY_MAX_TOTAL_BYTES,
        ) else {
            break;
        };
        let trimmed = line.trim();
        match kind {
            BoundedLine::Eof => break,
            BoundedLine::Complete => {
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_str::<super::codec::JournalLine>(trimmed) {
                    match parsed {
                        super::codec::JournalLine::Header { .. } => {}
                        super::codec::JournalLine::Snapshot {
                            dropped_prefix_messages,
                            messages,
                            ..
                        } => {
                            message_count = dropped_prefix_messages.saturating_add(messages.len());
                            if preview.is_empty() {
                                preview = elfin_ir::extract_session_preview(
                                    &messages,
                                    SUMMARY_PREVIEW_MAX_CHARS,
                                );
                            }
                        }
                        super::codec::JournalLine::Append { messages, .. } => {
                            message_count = message_count.saturating_add(messages.len());
                            if preview.is_empty() {
                                preview = elfin_ir::extract_session_preview(
                                    &messages,
                                    SUMMARY_PREVIEW_MAX_CHARS,
                                );
                            }
                        }
                    }
                }
            }
            BoundedLine::OversizedPrefix => {
                // Oversized line (e.g. huge tool result): count one message cheaply without full parse.
                if trimmed.contains("\"kind\":\"append\"") && trimmed.contains("\"messages\":[{") {
                    message_count = message_count.saturating_add(1);
                }
            }
        }
    }
    (message_count, preview)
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

    #[test]
    fn list_populates_recency_sorted_summaries_with_preview_and_count() {
        let dir = temp_dir("summaries");
        let id = "demo-sess";
        let path = dir.join(encode_session_filename(id));
        let content = format!(
            "{{\"kind\":\"header\",\"v\":1,\"session_id\":\"{id}\"}}\n\
             {{\"kind\":\"append\",\"v\":1,\"version\":1,\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"text\",\"text\":\"Inspect Skydive architecture\"}}],\"timestamp\":100}}]}}\n"
        );
        std::fs::write(&path, content).unwrap();

        let diag = ScanDiagnostics::default();
        let resp = list(&dir, &diag, &CancelToken::new()).expect("list");
        assert_eq!(resp.session_ids, vec![id.to_string()]);
        assert_eq!(resp.summaries.len(), 1);
        assert_eq!(resp.summaries[0].session_id, id);
        assert_eq!(resp.summaries[0].message_count, 1);
        assert_eq!(resp.summaries[0].preview, "Inspect Skydive architecture");
        assert!(resp.summaries[0].updated_at_ms > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
