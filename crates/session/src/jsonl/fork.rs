//! Lock-held atomic session fork (`fork_with_cancel`) with deterministic sorted lock ordering
//! `(min(src, dst), max(src, dst))`, atomic artifact copying, and lock-held rollback cleanup.

use super::artifacts;
use super::codec::{
    encode_session_stem, validate_session_id, JournalLineRef, JSONL_SCHEMA_VERSION,
};
use super::fs_util;
use super::reader::read_journal_locked;
use super::upgrade;
use super::vacuum::{build_snapshot_journal_bytes, SnapshotPayload};
use super::{CacheWriteUpdate, JsonlSessionStore};
use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::acquire_exclusive_lock;
use corin::core::CancelToken;
use elfin_ir::{SessionForkResponse, SessionRecord};

impl JsonlSessionStore {
    /// Fork an existing session into a brand-new `target_session_id` (optionally truncating to
    /// `up_to_message_count`), failing with `Busy` if the target already exists.
    ///
    /// Acquires deterministic sorted locks `(min(src, dst), max(src, dst))` across the entire
    /// fork (source read, target journal creation, atomic artifact copy, and lock-held cleanup on
    /// error) so no concurrent writer can race with or be wiped by rollback.
    pub fn fork_with_cancel(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
        cancel: &CancelToken,
    ) -> SessionStoreResult<SessionForkResponse> {
        validate_session_id(source_session_id)?;
        validate_session_id(target_session_id)?;
        if source_session_id == target_session_id {
            return Err(SessionStoreError::BadRequest(
                "source_session_id and target_session_id must differ".to_string(),
            ));
        }

        let src_lock_path = self.session_lock_path(source_session_id);
        let dst_lock_path = self.session_lock_path(target_session_id);
        let (_lock_first, _lock_second) = if src_lock_path <= dst_lock_path {
            let l1 = acquire_exclusive_lock(&src_lock_path, cancel)?;
            let l2 = acquire_exclusive_lock(&dst_lock_path, cancel)?;
            (l1, l2)
        } else {
            let l1 = acquire_exclusive_lock(&dst_lock_path, cancel)?;
            let l2 = acquire_exclusive_lock(&src_lock_path, cancel)?;
            (l1, l2)
        };

        let src_path = self.session_path(source_session_id);
        let (mut parsed_src, mut src_fp) = read_journal_locked(
            &src_path,
            source_session_id,
            self.max_file_bytes,
            self.salvage_truncated_tail,
            cancel,
        )?
        .ok_or_else(|| {
            SessionStoreError::BadRequest(format!(
                "source session `{source_session_id}` does not exist"
            ))
        })?;
        if parsed_src.record.instance.is_none() {
            let id = SessionRecord::new_instance();
            let tail = (src_fp.len as usize).saturating_sub(parsed_src.valid_prefix_bytes);
            src_fp = upgrade::stamp(&src_path, id, self.max_file_bytes, self.fsync, cancel)?;
            parsed_src.record.instance = Some(id);
            parsed_src.valid_prefix_bytes = (src_fp.len as usize).saturating_sub(tail);
        }
        if !parsed_src.had_salvaged_tail {
            self.put_cache_from_parsed(source_session_id, &parsed_src, src_fp);
        } else {
            self.drop_cache(source_session_id);
        }

        let target_path = self.session_path(target_session_id);
        if std::fs::symlink_metadata(&target_path).is_ok() {
            return Err(SessionStoreError::Busy(format!(
                "optimistic concurrency conflict creating session `{target_session_id}`: file already exists"
            )));
        }

        let mut messages = parsed_src.record.messages;
        if let Some(limit) = up_to_message_count {
            messages.truncate(limit);
            elfin_ir::validate_safe_session_prefix(&messages)
                .map_err(SessionStoreError::BadRequest)?;
        }
        let message_count = messages.len();
        let kept_compaction = parsed_src.record.compaction.filter(|cp| {
            (cp.covered_until > 0 || cp.pruned_until > 0)
                && cp.covered_until <= message_count
                && cp.pruned_until <= message_count
        });

        let target_instance = Some(SessionRecord::new_instance());
        let target_dropped = parsed_src.dropped_prefix_messages.min(message_count);
        let target_bytes = if target_dropped > 0 {
            build_snapshot_journal_bytes(SnapshotPayload {
                instance: target_instance,
                session_id: target_session_id,
                version: 1,
                system_prompt: parsed_src.record.system_prompt.as_deref(),
                dropped_prefix_messages: target_dropped,
                surviving_messages: &messages[target_dropped..],
                compaction: kept_compaction.as_ref(),
                usage_checkpoint: None,
            })?
        } else {
            let header = JournalLineRef::Header {
                instance: target_instance,
                v: JSONL_SCHEMA_VERSION,
                session_id: target_session_id,
            };
            let set_system_prompt = parsed_src.record.system_prompt.map(Some);
            let set_compaction = kept_compaction.clone().map(Some);
            let append = JournalLineRef::Append {
                v: JSONL_SCHEMA_VERSION,
                version: 1,
                set_system_prompt: set_system_prompt.as_ref(),
                messages: &messages,
                set_compaction: set_compaction.as_ref(),
                set_usage_checkpoint: None,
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

        if target_bytes.len() > self.max_file_bytes {
            return Err(SessionStoreError::Io(format!(
                "forked session `{target_session_id}` exceeds max_session_file_bytes ({})",
                self.max_file_bytes
            )));
        }

        let target_stem = encode_session_stem(target_session_id);
        fs_util::create_exclusive_file(
            &self.data_dir,
            &target_stem,
            target_session_id,
            &target_path,
            &target_bytes,
            self.fsync,
        )?;

        if let Err(err) = artifacts::copy_session_artifacts(
            &self.data_dir,
            source_session_id,
            target_session_id,
            self.fsync,
            self.max_session_artifacts,
            self.max_session_artifact_bytes,
        ) {
            // Safe rollback: we STILL exclusively hold the target lock and we just created
            // `target_path`, so no other writer can have observed or appended to it.
            self.drop_cache(target_session_id);
            let _ = std::fs::remove_file(&target_path);
            artifacts::remove_session_artifacts(&self.data_dir, target_session_id);
            return Err(err);
        }

        let target_covered = kept_compaction.as_ref().map_or(0, |cp| cp.covered_until);
        self.update_cache_after_write(CacheWriteUpdate {
            session_id: target_session_id,
            path: &target_path,
            instance: target_instance,
            version: 1,
            valid_prefix_bytes: target_bytes.len(),
            dropped_prefix_messages: target_dropped,
            covered_until: target_covered,
            compaction_line_count: usize::from(kept_compaction.is_some()),
        });

        Ok(SessionForkResponse {
            version: 1,
            message_count,
        })
    }
}
