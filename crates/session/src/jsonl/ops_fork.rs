//! Lock-held atomic session fork (`fork_session_with_cancel`) with deterministic sorted lock
//! ordering `(min(src, dst), max(src, dst))`, atomic artifact copying, and lock-held rollback
//! cleanup.

use super::artifacts;
use super::codec::{
    create_exclusive_session_file, encode_session_filename, encode_session_lock_filename,
    has_valid_dropped_prefix_compaction, validate_session_id, JournalLineRef, JSONL_SCHEMA_VERSION,
};
use super::meta_cache::{CacheWriteUpdate, SessionMetaCache};
use super::reader::{read_journal_locked, JournalReadMode};
use super::upgrade;
use super::vacuum::{build_snapshot_journal_bytes, SnapshotPayload};
use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::acquire_exclusive_lock;
use corin::core::CancelToken;
use elfin_ir::{SessionForkResponse, SessionRecord};
use std::path::Path;

pub(super) struct ForkContext<'a> {
    pub(super) data_dir: &'a Path,
    pub(super) fsync: bool,
    pub(super) salvage_truncated_tail: bool,
    pub(super) max_file_bytes: usize,
    pub(super) max_session_artifacts: usize,
    pub(super) max_session_artifact_bytes: usize,
    pub(super) meta_cache: &'a SessionMetaCache,
    pub(super) source_session_id: &'a str,
    pub(super) target_session_id: &'a str,
    pub(super) up_to_message_count: Option<usize>,
}

/// Fork an existing session into a brand-new `target_session_id` (optionally truncating to
/// `up_to_message_count`), failing with `Busy` if the target already exists.
///
/// Acquires deterministic sorted locks `(min(src, dst), max(src, dst))` across the entire fork
/// (source read, target journal creation, atomic artifact copy, and lock-held cleanup on error)
/// so no concurrent writer can race with or be wiped by rollback.
pub(super) fn fork_session_with_cancel(
    ctx: ForkContext<'_>,
    cancel: &CancelToken,
) -> SessionStoreResult<SessionForkResponse> {
    let source_session_id = ctx.source_session_id;
    let target_session_id = ctx.target_session_id;

    validate_session_id(source_session_id)?;
    validate_session_id(target_session_id)?;
    if source_session_id == target_session_id {
        return Err(SessionStoreError::BadRequest(
            "source_session_id and target_session_id must differ".to_string(),
        ));
    }

    let src_lock_path = ctx
        .data_dir
        .join(encode_session_lock_filename(source_session_id));
    let dst_lock_path = ctx
        .data_dir
        .join(encode_session_lock_filename(target_session_id));
    let (_lock_first, _lock_second) = if src_lock_path <= dst_lock_path {
        let l1 = acquire_exclusive_lock(&src_lock_path, cancel)?;
        let l2 = acquire_exclusive_lock(&dst_lock_path, cancel)?;
        (l1, l2)
    } else {
        let l1 = acquire_exclusive_lock(&dst_lock_path, cancel)?;
        let l2 = acquire_exclusive_lock(&src_lock_path, cancel)?;
        (l1, l2)
    };

    let source_goal = super::goal::read(ctx.data_dir, source_session_id)?;
    if source_goal
        .as_ref()
        .is_some_and(|g| g.state.pending().is_some())
    {
        return Err(super::goal::conflict());
    }
    if super::goal::read(ctx.data_dir, target_session_id)?.is_some() {
        return Err(super::goal::conflict());
    }
    let src_path = ctx
        .data_dir
        .join(encode_session_filename(source_session_id));
    let (mut parsed_src, mut src_fp) = read_journal_locked(
        &src_path,
        source_session_id,
        ctx.max_file_bytes,
        ctx.salvage_truncated_tail,
        JournalReadMode::FullHistory,
        cancel,
    )?
    .ok_or_else(|| {
        SessionStoreError::BadRequest(format!(
            "source session `{source_session_id}` does not exist"
        ))
    })?;
    if !has_valid_dropped_prefix_compaction(
        parsed_src.dropped_prefix_messages,
        parsed_src.record.compaction.as_ref(),
    ) {
        return Err(SessionStoreError::Corrupt(format!(
            "source session `{source_session_id}` has dropped_prefix_messages ({}) without a covering compaction checkpoint",
            parsed_src.dropped_prefix_messages
        )));
    }
    if source_goal
        .as_ref()
        .is_some_and(|g| Some(g.key.instance) != parsed_src.record.instance)
    {
        return Err(super::goal::conflict());
    }
    if parsed_src.record.instance.is_none() {
        let id = SessionRecord::new_instance();
        let tail = (src_fp.len as usize).saturating_sub(parsed_src.valid_prefix_bytes);
        src_fp = upgrade::stamp(&src_path, id, ctx.max_file_bytes, ctx.fsync, cancel)?;
        parsed_src.record.instance = Some(id);
        parsed_src.valid_prefix_bytes = (src_fp.len as usize).saturating_sub(tail);
    }
    if !parsed_src.had_salvaged_tail {
        ctx.meta_cache
            .put_from_parsed(source_session_id, &parsed_src, src_fp);
    } else {
        ctx.meta_cache.drop_entry(source_session_id);
    }

    if ctx.up_to_message_count.is_some_and(|limit| {
        limit < parsed_src.record.messages.len()
            && super::control::unresolved_calls(&parsed_src.record.messages)
    }) || !super::control::history_tracked(&parsed_src.record)
        || source_goal
            .as_ref()
            .is_some_and(|g| matches!(g.state, elfin_ir::goal::StoredState::Abandoned { .. }))
    {
        parsed_src.record.recovery.effects_tracked = Some(false);
    }
    let target_path = ctx
        .data_dir
        .join(encode_session_filename(target_session_id));
    if std::fs::symlink_metadata(&target_path).is_ok() {
        return Err(SessionStoreError::Busy(format!(
            "optimistic concurrency conflict creating session `{target_session_id}`: file already exists"
        )));
    }

    let mut messages = parsed_src.record.messages;
    if let Some(limit) = ctx.up_to_message_count {
        if limit > 0 && parsed_src.dropped_prefix_messages > 0 {
            let min_boundary = parsed_src.record.compaction.as_ref().map_or(
                parsed_src.dropped_prefix_messages,
                |cp| {
                    parsed_src
                        .dropped_prefix_messages
                        .max(cp.covered_until)
                        .max(cp.pruned_until)
                },
            );
            if limit < min_boundary {
                return Err(SessionStoreError::BadRequest(format!(
                    "cannot fork vacuumed session `{source_session_id}` at up_to_message_count={limit}: \
                     a vacuumed session cannot be forked before its compacted boundary ({min_boundary}); \
                     use 0 or >= {min_boundary}"
                )));
            }
        }
        messages.truncate(limit);
        elfin_ir::validate_safe_session_prefix(&messages).map_err(SessionStoreError::BadRequest)?;
    }

    let message_count = messages.len();
    let kept_compaction = parsed_src.record.compaction.filter(|cp| {
        (cp.covered_until > 0 || cp.pruned_until > 0)
            && cp.covered_until <= message_count
            && cp.pruned_until <= message_count
    });
    let target_dropped = parsed_src.dropped_prefix_messages.min(message_count);
    if !has_valid_dropped_prefix_compaction(target_dropped, kept_compaction.as_ref()) {
        return Err(SessionStoreError::BadRequest(format!(
            "cannot fork vacuumed session `{source_session_id}` at {message_count} messages: \
             truncation would drop compaction coverage for {target_dropped} vacuumed prefix messages"
        )));
    }

    let target_instance = Some(SessionRecord::new_instance());
    let target_bytes = if target_dropped > 0 {
        build_snapshot_journal_bytes(SnapshotPayload {
            instance: target_instance,
            session_id: target_session_id,
            version: 1,
            system_prompt: parsed_src.record.system_prompt.as_deref(),
            dropped_prefix_messages: target_dropped,
            surviving_messages: &messages[target_dropped..],
            extra_messages: &[],
            compaction: kept_compaction.as_ref(),
            usage_checkpoint: None,
            recovery: Some(&parsed_src.record.recovery),
        })?
    } else {
        let header = JournalLineRef::Header {
            instance: target_instance,
            v: JSONL_SCHEMA_VERSION,
            session_id: target_session_id,
        };
        let set_system_prompt = parsed_src.record.system_prompt.map(Some);
        let set_compaction = kept_compaction.clone().map(Some);
        let set_recovery =
            (!parsed_src.record.recovery.is_empty()).then_some(&parsed_src.record.recovery);
        let append = JournalLineRef::Append {
            v: JSONL_SCHEMA_VERSION,
            version: 1,
            set_system_prompt: set_system_prompt.as_ref(),
            messages: &messages,
            set_compaction: set_compaction.as_ref(),
            set_usage_checkpoint: None,
            set_recovery,
        };
        let mut buf = serde_json::to_vec(&header).map_err(|e| {
            SessionStoreError::Corrupt(format!("failed to serialize fork header: {e}"))
        })?;
        buf.push(b'\n');
        serde_json::to_writer(&mut buf, &append).map_err(|e| {
            SessionStoreError::Corrupt(format!("failed to serialize fork append: {e}"))
        })?;
        buf.push(b'\n');
        buf
    };

    if target_bytes.len() > ctx.max_file_bytes {
        return Err(SessionStoreError::Io(format!(
            "forked session `{target_session_id}` exceeds max_session_file_bytes ({})",
            ctx.max_file_bytes
        )));
    }

    create_exclusive_session_file(target_session_id, &target_path, &target_bytes, ctx.fsync)?;

    if let Err(err) = artifacts::copy_session_artifacts(
        ctx.data_dir,
        source_session_id,
        target_session_id,
        ctx.fsync,
        ctx.max_session_artifacts,
        ctx.max_session_artifact_bytes,
    ) {
        // Safe rollback: we STILL exclusively hold the target lock and we just created
        // `target_path`, so no other writer can have observed or appended to it.
        ctx.meta_cache.drop_entry(target_session_id);
        let _ = std::fs::remove_file(&target_path);
        artifacts::remove_session_artifacts(ctx.data_dir, target_session_id);
        return Err(err);
    }

    let target_covered = kept_compaction.as_ref().map_or(0, |cp| cp.covered_until);
    ctx.meta_cache.update_after_write(CacheWriteUpdate {
        session_id: target_session_id,
        path: &target_path,
        tracked_without_effects: parsed_src.record.recovery.effects_tracked == Some(true)
            && parsed_src.record.recovery.effects.is_empty(),
        instance: target_instance,
        version: 1,
        valid_prefix_bytes: target_bytes.len(),
        message_count,
        dropped_prefix_messages: target_dropped,
        covered_until: target_covered,
        compaction_line_count: usize::from(kept_compaction.is_some()),
        last_vacuum_no_reclaim_len: None,
    });

    Ok(SessionForkResponse {
        version: 1,
        message_count,
    })
}
