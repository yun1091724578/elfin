//! Lock-validated per-session journal metadata cache for [`super::JsonlSessionStore`].
//!
//! Stores `(version, instance, valid_prefix_bytes, message_count, dropped_prefix_messages,
//! covered_until, compaction_line_count, last_vacuum_no_reclaim_len)` keyed by `session_id` and
//! validated against the live disk [`FileFingerprint`] under the exclusive session lock.

use super::codec::{valid_covered_until, FileFingerprint};
use super::reader::ParsedJournal;
use corin::core::sync::Mutex;
use std::collections::HashMap;
use std::path::Path;

const MAX_META_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
pub(super) struct CachedSessionMeta {
    pub(super) instance: Option<u64>,
    pub(super) version: u64,
    pub(super) tracked_without_effects: bool,
    pub(super) valid_prefix_bytes: usize,
    pub(super) message_count: usize,
    pub(super) dropped_prefix_messages: usize,
    pub(super) covered_until: usize,
    pub(super) compaction_line_count: usize,
    /// File length at which a proactive (>= 75%) vacuum attempt returned `Ok(None)` because
    /// nothing could be reclaimed or the snapshot would not shrink. Reset whenever a new
    /// compaction record is appended or a vacuum succeeds.
    pub(super) last_vacuum_no_reclaim_len: Option<u64>,
    pub(super) fingerprint: FileFingerprint,
}

pub(super) struct CacheWriteUpdate<'a> {
    pub(super) session_id: &'a str,
    pub(super) path: &'a Path,
    pub(super) instance: Option<u64>,
    pub(super) version: u64,
    pub(super) tracked_without_effects: bool,
    pub(super) valid_prefix_bytes: usize,
    pub(super) message_count: usize,
    pub(super) dropped_prefix_messages: usize,
    pub(super) covered_until: usize,
    pub(super) compaction_line_count: usize,
    pub(super) last_vacuum_no_reclaim_len: Option<u64>,
}

pub(super) struct SessionMetaCache {
    entries: Mutex<HashMap<String, CachedSessionMeta>>,
}

impl SessionMetaCache {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn get_matching(
        &self,
        session_id: &str,
        fp: &FileFingerprint,
    ) -> Option<CachedSessionMeta> {
        let guard = self.entries.lock();
        guard
            .get(session_id)
            .filter(|entry| entry.fingerprint == *fp)
            .cloned()
    }

    pub(super) fn put_from_parsed(
        &self,
        session_id: &str,
        parsed: &ParsedJournal,
        fingerprint: FileFingerprint,
    ) {
        self.put(
            session_id,
            CachedSessionMeta {
                instance: parsed.record.instance,
                version: parsed.record.version,
                tracked_without_effects: parsed.record.recovery.effects_tracked == Some(true)
                    && parsed.record.recovery.effects.is_empty(),
                valid_prefix_bytes: parsed.valid_prefix_bytes,
                message_count: parsed.record.messages.len(),
                dropped_prefix_messages: parsed.dropped_prefix_messages,
                covered_until: valid_covered_until(&parsed.record),
                compaction_line_count: parsed.compaction_line_count,
                last_vacuum_no_reclaim_len: None,
                fingerprint,
            },
        );
    }

    pub(super) fn update_after_write(&self, update: CacheWriteUpdate<'_>) {
        if let Ok(post_meta) = std::fs::metadata(update.path) {
            self.put(
                update.session_id,
                CachedSessionMeta {
                    version: update.version,
                    tracked_without_effects: update.tracked_without_effects,
                    instance: update.instance,
                    valid_prefix_bytes: update.valid_prefix_bytes,
                    message_count: update.message_count,
                    dropped_prefix_messages: update.dropped_prefix_messages,
                    covered_until: update.covered_until,
                    compaction_line_count: update.compaction_line_count,
                    last_vacuum_no_reclaim_len: update.last_vacuum_no_reclaim_len,
                    fingerprint: FileFingerprint::from_meta(&post_meta),
                },
            );
        } else {
            self.drop_entry(update.session_id);
        }
    }

    pub(super) fn drop_entry(&self, session_id: &str) {
        let mut guard = self.entries.lock();
        guard.remove(session_id);
    }

    #[cfg(test)]
    pub(super) fn peek_raw(&self, session_id: &str) -> Option<CachedSessionMeta> {
        let guard = self.entries.lock();
        guard.get(session_id).cloned()
    }

    fn put(&self, session_id: &str, entry: CachedSessionMeta) {
        let mut guard = self.entries.lock();
        if guard.len() >= MAX_META_CACHE_ENTRIES && !guard.contains_key(session_id) {
            if let Some(victim) = guard.keys().next().cloned() {
                guard.remove(&victim);
            }
        }
        guard.insert(session_id.to_string(), entry);
    }
}
