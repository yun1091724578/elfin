//! Lock-held atomic journal vacuum / snapshot compaction for [`super::JsonlSessionStore`].
//!
//! When a session journal reaches >= 75% of `max_file_bytes` (or a new write such as `/compact`
//! would exceed `max_file_bytes`) and superseded history exists (`compaction.covered_until > 0`
//! or redundant compaction/append records), this module rewrites a minimal `Header + Snapshot`
//! file containing only the active checkpoint and surviving post-compaction messages while
//! keeping monotonic `version` and authoritative message indices 100% invariant.

use super::codec::{
    has_valid_dropped_prefix_compaction, map_io_err, valid_covered_until_with_delta,
    JournalLineRef, JSONL_SCHEMA_VERSION,
};
use super::reader::ParsedJournal;
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_fs::{atomic_write_with_cancel, AtomicWriteOptions};
use elfin_ir::{
    CompactionCheckpoint, Message, SessionAppend, SessionRecoveryState, UsageCheckpoint,
};
use std::io::ErrorKind;
use std::path::Path;
use std::time::SystemTime;

/// Trigger threshold fraction (`3/4 = 75%`) of `max_file_bytes` for proactive journal vacuum.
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
    pub(crate) compaction: Option<&'a CompactionCheckpoint>,
    pub(crate) usage_checkpoint: Option<&'a UsageCheckpoint>,
    pub(crate) recovery: Option<&'a SessionRecoveryState>,
}

/// Serialize a two-line `Header + Snapshot` journal buffer.
pub(crate) fn build_snapshot_journal_bytes(
    payload: SnapshotPayload<'_>,
) -> SessionStoreResult<Vec<u8>> {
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
        messages: payload.surviving_messages,
        compaction: payload.compaction,
        usage_checkpoint: payload.usage_checkpoint,
        recovery: payload.recovery.filter(|r| !r.is_empty()),
    };
    let mut buf = serde_json::to_vec(&header).map_err(|e| {
        SessionStoreError::Corrupt(format!("failed to serialize snapshot header: {e}"))
    })?;
    buf.push(b'\n');
    serde_json::to_writer(&mut buf, &snapshot).map_err(|e| {
        SessionStoreError::Corrupt(format!("failed to serialize session snapshot: {e}"))
    })?;
    buf.push(b'\n');
    Ok(buf)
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

/// Attempt a lock-held atomic journal vacuum applying `delta` on top of `parsed`.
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
    let total_compaction_lines = req
        .parsed
        .compaction_line_count
        .saturating_add(usize::from(delta.set_compaction.is_some()));
    let has_redundant_compaction = total_compaction_lines > 1;
    let exceeds_cap = req.next_append_bytes > req.max_file_bytes;
    let has_multi_append_at_cap = exceeds_cap && req.parsed.append_line_count > 1;

    if !drops_new_messages && !has_redundant_compaction && !has_multi_append_at_cap {
        return Ok(None);
    }

    let surviving_owned: Vec<Message>;
    let surviving_messages: &[Message] = if delta.messages.is_empty() {
        let start = new_dropped.min(record.messages.len());
        &record.messages[start..]
    } else if new_dropped >= record.messages.len() {
        let skip = (new_dropped - record.messages.len()).min(delta.messages.len());
        &delta.messages[skip..]
    } else {
        surviving_owned = record.messages[new_dropped..]
            .iter()
            .chain(delta.messages.iter())
            .cloned()
            .collect();
        &surviving_owned
    };

    let snapshot_bytes = build_snapshot_journal_bytes(SnapshotPayload {
        instance: req.instance,
        session_id: req.session_id,
        version: req.new_version,
        system_prompt: effective_system_prompt,
        dropped_prefix_messages: new_dropped,
        surviving_messages,
        compaction: effective_compaction,
        usage_checkpoint: effective_usage_checkpoint,
        recovery: Some(effective_recovery),
    })?;

    if snapshot_bytes.len() > req.max_file_bytes {
        return Ok(None);
    }
    if !exceeds_cap && snapshot_bytes.len() >= req.next_append_bytes {
        return Ok(None);
    }

    let opts = AtomicWriteOptions {
        fsync: req.fsync,
        preserve_mtime: req.preserve_modified,
    };
    if let Err(e) = atomic_write_with_cancel(req.path, &snapshot_bytes, opts, || {
        req.cancel.is_cancelled()
    }) {
        if e.kind() == ErrorKind::Interrupted || req.cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "vacuum session journal cancelled".to_string(),
            ));
        }
        return Err(map_io_err("vacuum session journal", req.path, e));
    }

    Ok(Some(VacuumOutcome {
        new_valid_prefix_bytes: snapshot_bytes.len(),
        new_message_count: record.messages.len().saturating_add(delta.messages.len()),
        dropped_prefix_messages: new_dropped,
        covered_until: valid_covered,
        compaction_line_count: usize::from(effective_compaction.is_some()),
    }))
}
