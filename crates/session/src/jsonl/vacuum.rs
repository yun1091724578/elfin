//! Lock-held atomic journal vacuum / snapshot compaction for [`super::JsonlSessionStore`].
//!
//! When a session journal reaches the bounded proactive vacuum threshold (`min(75% * max_file_bytes,
//! DEFAULT_PROACTIVE_VACUUM_BYTES)`) — or a new write such as `/compact` would exceed
//! `max_file_bytes` — and superseded history exists (`compaction.covered_until > 0` or redundant
//! compaction/append records), this module streams a minimal `Header + Snapshot` directly into a
//! private temp file and atomically replaces the journal while keeping monotonic `version` and
//! authoritative message indices 100% invariant.

use super::codec::{
    has_valid_dropped_prefix_compaction, map_io_err, valid_covered_until_with_delta,
    ChainedMessages, JournalLineRef, JSONL_SCHEMA_VERSION,
};
use super::reader::ParsedJournal;
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_fs::{atomic_write_stream_with_cancel, AtomicStreamOutcome, AtomicWriteOptions};
use elfin_ir::{
    CompactionCheckpoint, Message, SessionAppend, SessionRecoveryState, UsageCheckpoint,
};
use std::io::{self, BufWriter, ErrorKind, Write};
use std::path::Path;
use std::time::SystemTime;

/// Trigger threshold (`75%` of `max_file_bytes`) for emergency disk-cap journal vacuum.
///
/// Below this cap, full raw append history is preserved on disk for auditability and arbitrary
/// pre-compaction `/fork`; active-session memory stays O(active) via streaming active-window
/// prefix skipping in `reader.rs`.
pub(crate) fn vacuum_threshold_bytes(max_file_bytes: usize) -> usize {
    max_file_bytes.saturating_mul(3) / 4
}

pub(crate) struct SnapshotPayload<'a> {
    pub(crate) instance: Option<u64>,
    pub(crate) session_id: &'a str,
    pub(crate) version: u64,
    pub(crate) system_prompt: Option<&'a str>,
    pub(crate) dropped_prefix_messages: usize,
    pub(crate) surviving_messages: &'a [Message],
    pub(crate) extra_messages: &'a [Message],
    pub(crate) compaction: Option<&'a CompactionCheckpoint>,
    pub(crate) usage_checkpoint: Option<&'a UsageCheckpoint>,
    pub(crate) recovery: Option<&'a SessionRecoveryState>,
}

/// Stream a two-line `Header + Snapshot` journal directly into `writer` with zero message clones
/// and zero intermediate full-file `Vec<u8>` materialization.
fn write_snapshot_journal_to<W: Write>(
    writer: &mut W,
    payload: SnapshotPayload<'_>,
) -> io::Result<()> {
    let header = JournalLineRef::Header {
        instance: payload.instance,
        v: JSONL_SCHEMA_VERSION,
        session_id: payload.session_id,
    };
    let snapshot = JournalLineRef::Snapshot {
        v: JSONL_SCHEMA_VERSION,
        version: payload.version,
        system_prompt: payload.system_prompt,
        dropped_prefix_messages: payload.dropped_prefix_messages,
        messages: ChainedMessages(payload.surviving_messages, payload.extra_messages),
        compaction: payload.compaction,
        usage_checkpoint: payload.usage_checkpoint,
        recovery: payload.recovery.filter(|r| !r.is_empty()),
    };
    serde_json::to_writer(&mut *writer, &header)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("snapshot header: {e}")))?;
    writer.write_all(b"\n")?;
    serde_json::to_writer(&mut *writer, &snapshot)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("session snapshot: {e}")))?;
    writer.write_all(b"\n")?;
    Ok(())
}

/// Serialize a two-line `Header + Snapshot` journal buffer (used by bounded session fork creation).
pub(crate) fn build_snapshot_journal_bytes(
    payload: SnapshotPayload<'_>,
) -> SessionStoreResult<Vec<u8>> {
    let mut buf = Vec::new();
    write_snapshot_journal_to(&mut buf, payload)
        .map_err(|e| SessionStoreError::Corrupt(format!("failed to serialize {e}")))?;
    Ok(buf)
}

/// Bounded streaming byte-counting writer that aborts early with `ErrorKind::FileTooLarge` (mapped
/// to `AtomicStreamOutcome::Skip`) if the snapshot would exceed the allowed byte budget.
struct BoundedCountingWriter<W> {
    inner: W,
    written: usize,
    limit: usize,
    limit_exceeded: bool,
}

impl<W: Write> BoundedCountingWriter<W> {
    fn new(inner: W, limit: usize) -> Self {
        Self {
            inner,
            written: 0,
            limit,
            limit_exceeded: false,
        }
    }
}

impl<W: Write> Write for BoundedCountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            self.limit_exceeded = true;
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "snapshot exceeded byte budget",
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) struct VacuumOutcome {
    pub(crate) new_valid_prefix_bytes: usize,
    pub(crate) new_message_count: usize,
    pub(crate) dropped_prefix_messages: usize,
    pub(crate) covered_until: usize,
    pub(crate) compaction_line_count: usize,
}

pub(crate) struct VacuumRequest<'a> {
    pub(crate) path: &'a Path,
    pub(crate) session_id: &'a str,
    pub(crate) instance: Option<u64>,
    pub(crate) new_version: u64,
    pub(crate) parsed: &'a ParsedJournal,
    pub(crate) delta: &'a SessionAppend,
    pub(crate) next_append_bytes: usize,
    pub(crate) max_file_bytes: usize,
    pub(crate) preserve_modified: Option<SystemTime>,
    pub(crate) fsync: bool,
    pub(crate) cancel: &'a CancelToken,
}

/// Attempt a lock-held streaming atomic journal vacuum applying `delta` on top of `parsed`.
///
/// Returns `Ok(Some(outcome))` if the journal was atomically rewritten into a smaller `Snapshot`
/// fitting within `max_file_bytes`, or `Ok(None)` if no superseded history could be reclaimed
/// (or the compacted snapshot would not fit / would not shrink an in-bounds journal).
pub(crate) fn try_vacuum_and_commit(
    req: VacuumRequest<'_>,
) -> SessionStoreResult<Option<VacuumOutcome>> {
    let record = &req.parsed.record;
    let delta = req.delta;

    let effective_system_prompt = match &delta.set_system_prompt {
        Some(opt) => opt.as_deref(),
        None => record.system_prompt.as_deref(),
    };
    let effective_compaction = match &delta.set_compaction {
        Some(opt) => opt.as_ref(),
        None => record.compaction.as_ref(),
    };
    let effective_usage_checkpoint = match &delta.set_usage_checkpoint {
        Some(opt) => opt.as_ref(),
        None => record.usage_checkpoint.as_ref(),
    };
    let effective_recovery = delta.set_recovery.as_ref().unwrap_or(&record.recovery);

    let valid_covered = valid_covered_until_with_delta(record, delta);
    let new_dropped = req.parsed.dropped_prefix_messages.max(valid_covered);
    if !has_valid_dropped_prefix_compaction(new_dropped, effective_compaction) {
        return Ok(None);
    }

    let drops_new_messages = new_dropped > req.parsed.dropped_prefix_messages;
    // Preserve whether the prefix was checked before losing the only copy.
    let mut tracked_recovery;
    let unresolved = drops_new_messages
        && (super::control::unresolved_calls(
            &record.messages[..new_dropped.min(record.messages.len())],
        ) || super::control::unresolved_calls(
            &delta.messages[..new_dropped
                .saturating_sub(record.messages.len())
                .min(delta.messages.len())],
        ));
    let effective_recovery =
        if drops_new_messages && (unresolved || effective_recovery.effects_tracked.is_none()) {
            tracked_recovery = effective_recovery.clone();
            tracked_recovery.effects_tracked =
                Some(!unresolved && super::control::history_tracked(record));
            &tracked_recovery
        } else {
            effective_recovery
        };
    let total_compaction_lines = req
        .parsed
        .compaction_line_count
        .saturating_add(usize::from(delta.set_compaction.is_some()));
    let has_redundant_compaction = total_compaction_lines > 1;
    let exceeds_cap = req.next_append_bytes > req.max_file_bytes;
    let has_multi_append_at_cap = exceeds_cap && req.parsed.append_line_count > 1;

    // Confirmation replaces the evidence list in a checkpoint. Even a single
    // snapshot can fit the new evidence while an additional copy cannot.
    let replaces_effects_at_cap =
        exceeds_cap && delta.set_recovery.is_some() && !record.recovery.effects.is_empty();
    if !drops_new_messages
        && !has_redundant_compaction
        && !has_multi_append_at_cap
        && !replaces_effects_at_cap
    {
        return Ok(None);
    }

    let (surviving_head, surviving_extra): (&[Message], &[Message]) = if delta.messages.is_empty() {
        let start = new_dropped.min(record.messages.len());
        (&record.messages[start..], &[])
    } else if new_dropped >= record.messages.len() {
        let skip = (new_dropped - record.messages.len()).min(delta.messages.len());
        (&delta.messages[skip..], &[])
    } else {
        (&record.messages[new_dropped..], &delta.messages)
    };

    // Strict size budget: never exceed `max_file_bytes`, and when already in-bounds require
    // strict shrinkage (`written < next_append_bytes`) before committing the rewrite.
    let write_limit = if exceeds_cap {
        req.max_file_bytes
    } else {
        req.max_file_bytes
            .min(req.next_append_bytes.saturating_sub(1))
    };

    let opts = AtomicWriteOptions {
        fsync: req.fsync,
        preserve_mtime: req.preserve_modified,
    };
    let mut written_bytes = 0usize;
    let outcome = atomic_write_stream_with_cancel(
        req.path,
        opts,
        || req.cancel.is_cancelled(),
        |stage| {
            let mut counted =
                BoundedCountingWriter::new(BufWriter::with_capacity(64 * 1024, stage), write_limit);
            let res = write_snapshot_journal_to(
                &mut counted,
                SnapshotPayload {
                    instance: req.instance,
                    session_id: req.session_id,
                    version: req.new_version,
                    system_prompt: effective_system_prompt,
                    dropped_prefix_messages: new_dropped,
                    surviving_messages: surviving_head,
                    extra_messages: surviving_extra,
                    compaction: effective_compaction,
                    usage_checkpoint: effective_usage_checkpoint,
                    recovery: Some(effective_recovery),
                },
            );
            match res {
                Ok(()) => {
                    counted.flush()?;
                    written_bytes = counted.written;
                    Ok(AtomicStreamOutcome::Commit)
                }
                Err(_) if counted.limit_exceeded => Ok(AtomicStreamOutcome::Skip),
                Err(e) => Err(e),
            }
        },
    );
    match outcome {
        Ok(AtomicStreamOutcome::Skip) => return Ok(None),
        Ok(AtomicStreamOutcome::Commit) => {}
        Err(e) => {
            if e.kind() == ErrorKind::Interrupted || req.cancel.is_cancelled() {
                return Err(SessionStoreError::Cancelled(
                    "vacuum session journal cancelled".to_string(),
                ));
            }
            if e.kind() == ErrorKind::InvalidData {
                return Err(SessionStoreError::Corrupt(format!(
                    "failed to serialize {e}"
                )));
            }
            return Err(map_io_err("vacuum session journal", req.path, e));
        }
    }

    Ok(Some(VacuumOutcome {
        new_valid_prefix_bytes: written_bytes,
        new_message_count: record.messages.len().saturating_add(delta.messages.len()),
        dropped_prefix_messages: new_dropped,
        covered_until: valid_covered,
        compaction_line_count: usize::from(effective_compaction.is_some()),
    }))
}
