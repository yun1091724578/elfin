//! Append-only JSONL session storage engine with O(delta) writes, cross-process OS file locks,
//! optimistic CAS (`expected_version`), lock-protected metadata caching, atomic journal vacuum,
//! SHA-256 safe filename encoding, content-addressed per-session artifact storage, and fail-closed
//! corruption detection.

mod artifacts;
mod codec;
mod fork;
mod fs_util;
mod index;
mod reader;
mod upgrade;
mod vacuum;

pub use artifacts::{
    compute_artifact_id, DEFAULT_READ_ARTIFACT_BYTES, MAX_ARTIFACT_BYTES, MAX_READ_ARTIFACT_BYTES,
};
pub(crate) use codec::sha256;
pub(crate) use codec::validate_session_id;
pub use codec::{encode_session_filename, JSONL_SCHEMA_VERSION};

use crate::config::{validate_config, SessionPluginConfig};
pub use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::acquire_exclusive_lock;
use codec::{encode_session_stem, map_io_err, FileFingerprint, JournalLineRef};
use corin::core::sync::Mutex;
use corin::core::CancelToken;
use elfin_ir::{
    SessionAppend, SessionForkResponse, SessionPutArtifactResponse, SessionReadArtifactResponse,
    SessionRecord, SessionRepairResponse,
};
use reader::{read_journal_locked, ParsedJournal};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use vacuum::{try_vacuum_and_commit, VacuumRequest};

pub(super) struct CacheWriteUpdate<'a> {
    pub(super) session_id: &'a str,
    pub(super) path: &'a Path,
    pub(super) instance: Option<u64>,
    pub(super) version: u64,
    pub(super) valid_prefix_bytes: usize,
    pub(super) dropped_prefix_messages: usize,
    pub(super) covered_until: usize,
    pub(super) compaction_line_count: usize,
}

#[derive(Debug, Clone)]
struct CachedSessionMeta {
    instance: Option<u64>,
    version: u64,
    valid_prefix_bytes: usize,
    dropped_prefix_messages: usize,
    covered_until: usize,
    compaction_line_count: usize,
    fingerprint: FileFingerprint,
}

struct ExistingJournalState {
    version: u64,
    valid_prefix_bytes: usize,
    had_salvaged_tail: bool,
    instance: Option<u64>,
    dropped_prefix_messages: usize,
    covered_until: usize,
    compaction_line_count: usize,
    parsed: Option<ParsedJournal>,
}

/// Persistent per-session JSONL store protected by cross-process OS exclusive file locks
/// (`LockFileEx` on Windows / `flock` on Unix) and lock-validated metadata caching so concurrent
/// processes, independent store instances, and process restarts share exact optimistic CAS
/// (`expected_version`) consistency with O(1) common-case appends.
pub struct JsonlSessionStore {
    data_dir: PathBuf,
    fsync: bool,
    salvage_truncated_tail: bool,
    max_file_bytes: usize,
    max_session_artifacts: usize,
    max_session_artifact_bytes: usize,
    meta_cache: Mutex<HashMap<String, CachedSessionMeta>>,
}

impl JsonlSessionStore {
    pub fn open(config: &SessionPluginConfig) -> SessionStoreResult<Self> {
        if let Err(issues) = validate_config(config) {
            return Err(SessionStoreError::BadRequest(issues.join("; ")));
        }
        let raw_dir = PathBuf::from(&config.data_dir);
        if !raw_dir.exists() {
            if config.create_dir_if_missing {
                fs_util::create_private_dir_all(&raw_dir).map_err(|e| {
                    SessionStoreError::Io(format!(
                        "failed to create session data_dir `{}`: {e}",
                        raw_dir.display()
                    ))
                })?;
            } else {
                return Err(SessionStoreError::Io(format!(
                    "session data_dir `{}` does not exist",
                    raw_dir.display()
                )));
            }
        }
        let canonical_dir = std::fs::canonicalize(&raw_dir).map_err(|e| {
            SessionStoreError::Io(format!(
                "failed to canonicalize session data_dir `{}`: {e}",
                raw_dir.display()
            ))
        })?;
        if !canonical_dir.is_dir() {
            return Err(SessionStoreError::Io(format!(
                "session data_dir `{}` is not a directory",
                canonical_dir.display()
            )));
        }
        Ok(Self {
            data_dir: canonical_dir,
            fsync: config.fsync,
            salvage_truncated_tail: config.salvage_truncated_tail,
            max_file_bytes: config.max_session_file_bytes,
            max_session_artifacts: config.max_session_artifacts,
            max_session_artifact_bytes: config.max_session_artifact_bytes,
            meta_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn load(&self, session_id: &str) -> SessionStoreResult<Option<SessionRecord>> {
        self.load_with_cancel(session_id, &CancelToken::new())
    }

    pub fn load_with_cancel(
        &self,
        session_id: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<Option<SessionRecord>> {
        validate_session_id(session_id)?;
        let lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);
        match read_journal_locked(
            &path,
            session_id,
            self.max_file_bytes,
            self.salvage_truncated_tail,
            cancel,
        )? {
            Some((mut parsed, mut fp)) => {
                if parsed.record.instance.is_none() {
                    let id = SessionRecord::new_instance();
                    let tail = (fp.len as usize).saturating_sub(parsed.valid_prefix_bytes);
                    fp = upgrade::stamp(&path, id, self.max_file_bytes, self.fsync, cancel)?;
                    parsed.record.instance = Some(id);
                    parsed.valid_prefix_bytes = (fp.len as usize).saturating_sub(tail);
                }
                if !parsed.had_salvaged_tail {
                    self.put_cache_from_parsed(session_id, &parsed, fp);
                } else {
                    self.drop_cache(session_id);
                }
                Ok(Some(parsed.record))
            }
            None => {
                self.drop_cache(session_id);
                lock.release_and_prune_if_unused(&path);
                Ok(None)
            }
        }
    }

    pub fn repair(&self, session_id: &str) -> SessionStoreResult<SessionRepairResponse> {
        self.repair_with_cancel(session_id, &CancelToken::new())
    }

    /// Explicitly salvage and truncate a torn trailing JSONL line after a valid header while
    /// preserving fail-closed `Corrupt` errors on missing/corrupt headers or mid-file corruption.
    pub fn repair_with_cancel(
        &self,
        session_id: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<SessionRepairResponse> {
        validate_session_id(session_id)?;
        let lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.is_file() && meta.len() == 0 {
                std::fs::remove_file(&path)
                    .map_err(|e| map_io_err("remove empty session debris", &path, e))?;
                self.drop_cache(session_id);
                lock.release_and_prune_if_unused(&path);
                return Ok(SessionRepairResponse {
                    existed: true,
                    repaired: true,
                    recovered_version: 0,
                    truncated_bytes: 0,
                });
            }
        }
        match read_journal_locked(&path, session_id, self.max_file_bytes, true, cancel)? {
            None => {
                self.drop_cache(session_id);
                lock.release_and_prune_if_unused(&path);
                Ok(SessionRepairResponse {
                    existed: false,
                    repaired: false,
                    recovered_version: 0,
                    truncated_bytes: 0,
                })
            }
            Some((parsed, fp)) => {
                if !parsed.had_salvaged_tail {
                    self.put_cache_from_parsed(session_id, &parsed, fp);
                    return Ok(SessionRepairResponse {
                        existed: true,
                        repaired: false,
                        recovered_version: parsed.record.version,
                        truncated_bytes: 0,
                    });
                }

                let truncated_bytes = fp.len.saturating_sub(parsed.valid_prefix_bytes as u64);
                let file = OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .map_err(|e| map_io_err("open session file for repair", &path, e))?;
                file.set_len(parsed.valid_prefix_bytes as u64)
                    .map_err(|e| map_io_err("truncate torn session tail", &path, e))?;
                // Repair is maintenance, not a new conversation. Preserve directory ordering.
                if let Some(modified) = fp.modified {
                    file.set_modified(modified).map_err(|e| {
                        map_io_err("restore session activity after repair", &path, e)
                    })?;
                }
                if self.fsync {
                    file.sync_data()
                        .map_err(|e| map_io_err("fsync repaired session file", &path, e))?;
                }
                drop(file);

                if let Ok(post_meta) = std::fs::metadata(&path) {
                    self.put_cache_from_parsed(
                        session_id,
                        &parsed,
                        FileFingerprint::from_meta(&post_meta),
                    );
                } else {
                    self.drop_cache(session_id);
                }

                Ok(SessionRepairResponse {
                    existed: true,
                    repaired: true,
                    recovered_version: parsed.record.version,
                    truncated_bytes,
                })
            }
        }
    }

    pub fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> SessionStoreResult<u64> {
        self.append_with_cancel(session_id, expected_version, delta, &CancelToken::new())
    }

    pub fn append_with_cancel(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
        cancel: &CancelToken,
    ) -> SessionStoreResult<u64> {
        validate_session_id(session_id)?;
        let _lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);

        let stat_meta = match std::fs::metadata(&path) {
            Ok(m) => {
                if !m.is_file() {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session path `{}` is not a regular file",
                        path.display()
                    )));
                }
                Some(m)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(map_io_err("stat session file", &path, e)),
        };

        // Checkpoint-only commits advance CAS, but do not move an idle session
        // ahead of a more recent conversation in the directory.
        let previous_activity = if delta.messages.is_empty() {
            stat_meta.as_ref().and_then(|meta| meta.modified().ok())
        } else {
            None
        };

        let existing_state: Option<ExistingJournalState> = match stat_meta {
            None => {
                self.drop_cache(session_id);
                None
            }
            Some(meta) => {
                let fp = FileFingerprint::from_meta(&meta);
                if let Some(cached) = self.get_matching_cache(session_id, &fp) {
                    Some(ExistingJournalState {
                        version: cached.version,
                        valid_prefix_bytes: cached.valid_prefix_bytes,
                        had_salvaged_tail: false,
                        instance: cached.instance,
                        dropped_prefix_messages: cached.dropped_prefix_messages,
                        covered_until: cached.covered_until,
                        compaction_line_count: cached.compaction_line_count,
                        parsed: None,
                    })
                } else {
                    match read_journal_locked(
                        &path,
                        session_id,
                        self.max_file_bytes,
                        self.salvage_truncated_tail,
                        cancel,
                    )? {
                        Some((parsed, read_fp)) => {
                            if !parsed.had_salvaged_tail {
                                self.put_cache_from_parsed(session_id, &parsed, read_fp);
                            }
                            let covered_until = vacuum::valid_covered_until(&parsed.record);
                            Some(ExistingJournalState {
                                version: parsed.record.version,
                                valid_prefix_bytes: parsed.valid_prefix_bytes,
                                had_salvaged_tail: parsed.had_salvaged_tail,
                                instance: parsed.record.instance,
                                dropped_prefix_messages: parsed.dropped_prefix_messages,
                                covered_until,
                                compaction_line_count: parsed.compaction_line_count,
                                parsed: Some(parsed),
                            })
                        }
                        None => {
                            self.drop_cache(session_id);
                            None
                        }
                    }
                }
            }
        };

        let instance = match &existing_state {
            Some(st) if delta.instance.is_some() && st.instance != delta.instance => {
                return Err(SessionStoreError::Busy(format!(
                    "session {session_id} was replaced"
                )))
            }
            Some(st) => st.instance,
            None => Some(delta.instance.unwrap_or_else(SessionRecord::new_instance)),
        };
        let current_version = existing_state.as_ref().map_or(0, |st| st.version);
        if current_version != expected_version {
            return Err(SessionStoreError::Busy(format!(
                "optimistic concurrency conflict on session `{session_id}`: expected version {expected_version}, found {current_version}"
            )));
        }

        let new_version = expected_version.saturating_add(1);
        let append_line = JournalLineRef::Append {
            v: JSONL_SCHEMA_VERSION,
            version: new_version,
            set_system_prompt: delta.set_system_prompt.as_ref(),
            messages: &delta.messages,
            set_compaction: delta.set_compaction.as_ref(),
            set_usage_checkpoint: delta.set_usage_checkpoint.as_ref(),
        };
        let mut append_json = serde_json::to_string(&append_line).map_err(|e| {
            SessionStoreError::Corrupt(format!("failed to serialize session append: {e}"))
        })?;
        append_json.push('\n');

        let (new_valid_prefix_bytes, new_dropped, new_covered, new_compaction_lines) =
            match existing_state {
                Some(mut st) => {
                    let next_bytes = st.valid_prefix_bytes.saturating_add(append_json.len());
                    let vacuum_threshold = vacuum::vacuum_threshold_bytes(self.max_file_bytes);
                    let delta_has_new_coverage = delta.set_compaction.as_ref().is_some_and(|opt| {
                        opt.as_ref()
                            .is_some_and(|cp| cp.covered_until > st.dropped_prefix_messages)
                    });
                    let has_superseded_hint = st.covered_until > st.dropped_prefix_messages
                        || st.compaction_line_count > 1
                        || delta_has_new_coverage
                        || (delta.set_compaction.is_some() && st.compaction_line_count >= 1);

                    let should_try_vacuum = next_bytes > self.max_file_bytes
                        || (next_bytes >= vacuum_threshold && has_superseded_hint);

                    if should_try_vacuum {
                        let parsed = match st.parsed.take() {
                            Some(p) => p,
                            None => match read_journal_locked(
                                &path,
                                session_id,
                                self.max_file_bytes,
                                self.salvage_truncated_tail,
                                cancel,
                            )? {
                                Some((p, _)) => p,
                                None => {
                                    return Err(SessionStoreError::Io(format!(
                                        "session `{session_id}` vanished during journal vacuum"
                                    )))
                                }
                            },
                        };
                        if let Some(outcome) = try_vacuum_and_commit(VacuumRequest {
                            path: &path,
                            session_id,
                            instance,
                            new_version,
                            parsed: &parsed,
                            delta: &delta,
                            next_append_bytes: next_bytes,
                            max_file_bytes: self.max_file_bytes,
                            preserve_modified: previous_activity,
                            fsync: self.fsync,
                            cancel,
                        })? {
                            self.update_cache_after_write(CacheWriteUpdate {
                                session_id,
                                path: &path,
                                instance,
                                version: new_version,
                                valid_prefix_bytes: outcome.new_valid_prefix_bytes,
                                dropped_prefix_messages: outcome.dropped_prefix_messages,
                                covered_until: outcome.covered_until,
                                compaction_line_count: outcome.compaction_line_count,
                            });
                            return Ok(new_version);
                        }
                    }

                    if next_bytes > self.max_file_bytes {
                        return Err(SessionStoreError::Io(format!(
                            "session `{session_id}` would exceed max_session_file_bytes ({})",
                            self.max_file_bytes
                        )));
                    }
                    if st.had_salvaged_tail {
                        let file = OpenOptions::new()
                            .write(true)
                            .open(&path)
                            .map_err(|e| map_io_err("open for tail truncate", &path, e))?;
                        file.set_len(st.valid_prefix_bytes as u64)
                            .map_err(|e| map_io_err("truncate salvaged tail", &path, e))?;
                    }
                    let mut file = OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .map_err(|e| map_io_err("open for append", &path, e))?;
                    let write_res = (|| -> std::io::Result<()> {
                        file.write_all(append_json.as_bytes())?;
                        if let Some(modified) = previous_activity {
                            // Windows append-only handles lack FILE_WRITE_ATTRIBUTES.
                            OpenOptions::new()
                                .write(true)
                                .open(&path)?
                                .set_modified(modified)?;
                        }
                        if self.fsync {
                            file.sync_data()?;
                        }
                        Ok(())
                    })();
                    if let Err(e) = write_res {
                        if file.set_len(st.valid_prefix_bytes as u64).is_err() {
                            drop(file);
                            if let Ok(trunc_file) = OpenOptions::new().write(true).open(&path) {
                                let _ = trunc_file.set_len(st.valid_prefix_bytes as u64);
                            }
                        }
                        self.drop_cache(session_id);
                        return Err(map_io_err("append journal line", &path, e));
                    }

                    let updated_covered = match &delta.set_compaction {
                        Some(Some(cp)) => cp.covered_until,
                        Some(None) => 0,
                        None => st.covered_until,
                    };
                    let updated_compaction_lines = st
                        .compaction_line_count
                        .saturating_add(usize::from(delta.set_compaction.is_some()));
                    (
                        next_bytes,
                        st.dropped_prefix_messages,
                        updated_covered,
                        updated_compaction_lines,
                    )
                }
                None => {
                    let header = JournalLineRef::Header {
                        instance,
                        v: JSONL_SCHEMA_VERSION,
                        session_id,
                    };
                    let mut header_json = serde_json::to_string(&header).map_err(|e| {
                        SessionStoreError::Corrupt(format!(
                            "failed to serialize session header: {e}"
                        ))
                    })?;
                    header_json.push('\n');
                    let total = header_json.len().saturating_add(append_json.len());
                    if total > self.max_file_bytes {
                        return Err(SessionStoreError::Io(format!(
                    "initial write for session `{session_id}` exceeds max_session_file_bytes ({})",
                    self.max_file_bytes
                )));
                    }
                    let mut buf = Vec::with_capacity(total);
                    buf.extend_from_slice(header_json.as_bytes());
                    buf.extend_from_slice(append_json.as_bytes());
                    let stem = encode_session_stem(session_id);
                    fs_util::create_exclusive_file(
                        &self.data_dir,
                        &stem,
                        session_id,
                        &path,
                        &buf,
                        self.fsync,
                    )?;
                    let covered = delta
                        .set_compaction
                        .as_ref()
                        .and_then(|opt| opt.as_ref())
                        .map_or(0, |cp| cp.covered_until);
                    (
                        total,
                        0,
                        covered,
                        usize::from(delta.set_compaction.is_some()),
                    )
                }
            };

        self.update_cache_after_write(CacheWriteUpdate {
            session_id,
            path: &path,
            instance,
            version: new_version,
            valid_prefix_bytes: new_valid_prefix_bytes,
            dropped_prefix_messages: new_dropped,
            covered_until: new_covered,
            compaction_line_count: new_compaction_lines,
        });
        Ok(new_version)
    }

    pub fn reset(&self, session_id: &str) -> SessionStoreResult<bool> {
        self.reset_with_cancel(session_id, &CancelToken::new())
    }

    pub fn reset_with_cancel(
        &self,
        session_id: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<bool> {
        validate_session_id(session_id)?;
        let lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        self.drop_cache(session_id);
        let path = self.session_path(session_id);
        let removed = match std::fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(map_io_err("remove session file", &path, e)),
        };
        artifacts::remove_session_artifacts(&self.data_dir, session_id);
        lock.release_and_prune_if_unused(&path);
        Ok(removed)
    }

    pub fn delete(&self, session_id: &str) -> SessionStoreResult<bool> {
        self.delete_with_cancel(session_id, &CancelToken::new())
    }

    pub fn delete_with_cancel(
        &self,
        session_id: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<bool> {
        self.reset_with_cancel(session_id, cancel)
    }

    pub fn fork(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
    ) -> SessionStoreResult<SessionForkResponse> {
        self.fork_with_cancel(
            source_session_id,
            target_session_id,
            up_to_message_count,
            &CancelToken::new(),
        )
    }

    pub fn contains(&self, session_id: &str) -> SessionStoreResult<bool> {
        self.contains_with_cancel(session_id, &CancelToken::new())
    }

    pub fn contains_with_cancel(
        &self,
        session_id: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<bool> {
        validate_session_id(session_id)?;
        let lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => Ok(meta.len() > 0),
            Ok(_) => Err(SessionStoreError::Corrupt(format!(
                "session path `{}` is not a regular file",
                path.display()
            ))),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                lock.release_and_prune_if_unused(&path);
                Ok(false)
            }
            Err(e) => Err(map_io_err("stat session file", &path, e)),
        }
    }

    pub fn list_sessions(&self) -> SessionStoreResult<Vec<String>> {
        self.list_sessions_with_cancel(&CancelToken::new())
    }

    pub fn list_sessions_with_cancel(
        &self,
        cancel: &CancelToken,
    ) -> SessionStoreResult<Vec<String>> {
        Ok(self.directory(cancel)?.session_ids)
    }

    pub(crate) fn directory(
        &self,
        cancel: &CancelToken,
    ) -> SessionStoreResult<elfin_ir::SessionListResponse> {
        index::list(&self.data_dir, cancel)
    }

    pub fn session_count(&self) -> SessionStoreResult<usize> {
        self.session_count_with_cancel(&CancelToken::new())
    }

    pub fn session_count_with_cancel(&self, cancel: &CancelToken) -> SessionStoreResult<usize> {
        Ok(index::scan_session_entries(&self.data_dir, cancel)?.len())
    }

    pub fn evict_idle(&self, protected_ids: &HashSet<String>) -> SessionStoreResult<bool> {
        self.evict_idle_with_cancel(protected_ids, &CancelToken::new())
    }

    pub fn evict_idle_with_cancel(
        &self,
        protected_ids: &HashSet<String>,
        cancel: &CancelToken,
    ) -> SessionStoreResult<bool> {
        let mut candidates: Vec<(SystemTime, u64, String, PathBuf)> =
            index::scan_session_entries(&self.data_dir, cancel)?
                .into_iter()
                .filter(|(id, _, _, _)| !protected_ids.contains(id))
                .map(|(id, path, mtime, len)| (mtime, len, id, path))
                .collect();
        if candidates.is_empty() {
            return Ok(false);
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        for (snapshot_mtime, snapshot_len, sid, victim_path) in candidates {
            if cancel.is_cancelled() {
                return Err(SessionStoreError::Cancelled(
                    "evict_idle cancelled".to_string(),
                ));
            }
            let lock = acquire_exclusive_lock(&self.session_lock_path(&sid), cancel)?;
            match std::fs::metadata(&victim_path) {
                Ok(cur_meta) => {
                    if cur_meta
                        .modified()
                        .ok()
                        .is_some_and(|cur_mtime| cur_mtime != snapshot_mtime)
                        || cur_meta.len() != snapshot_len
                    {
                        continue;
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    lock.release_and_prune_if_unused(&victim_path);
                    continue;
                }
                Err(e) => return Err(map_io_err("stat idle session candidate", &victim_path, e)),
            }
            self.drop_cache(&sid);
            match std::fs::remove_file(&victim_path) {
                Ok(()) => {
                    artifacts::remove_session_artifacts(&self.data_dir, &sid);
                    lock.release_and_prune_if_unused(&victim_path);
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    lock.release_and_prune_if_unused(&victim_path);
                    continue;
                }
                Err(e) => return Err(map_io_err("evict idle session file", &victim_path, e)),
            }
        }
        Ok(false)
    }

    pub fn session_path(&self, session_id: &str) -> PathBuf {
        self.data_dir.join(encode_session_filename(session_id))
    }

    fn session_lock_path(&self, session_id: &str) -> PathBuf {
        self.data_dir
            .join(format!("{}.lock", encode_session_stem(session_id)))
    }

    fn get_matching_cache(
        &self,
        session_id: &str,
        fp: &FileFingerprint,
    ) -> Option<CachedSessionMeta> {
        let guard = self.meta_cache.lock();
        guard
            .get(session_id)
            .filter(|entry| entry.fingerprint == *fp)
            .cloned()
    }

    fn put_cache_from_parsed(
        &self,
        session_id: &str,
        parsed: &ParsedJournal,
        fingerprint: FileFingerprint,
    ) {
        self.put_cache(
            session_id,
            CachedSessionMeta {
                instance: parsed.record.instance,
                version: parsed.record.version,
                valid_prefix_bytes: parsed.valid_prefix_bytes,
                dropped_prefix_messages: parsed.dropped_prefix_messages,
                covered_until: vacuum::valid_covered_until(&parsed.record),
                compaction_line_count: parsed.compaction_line_count,
                fingerprint,
            },
        );
    }

    pub(super) fn update_cache_after_write(&self, update: CacheWriteUpdate<'_>) {
        if let Ok(post_meta) = std::fs::metadata(update.path) {
            self.put_cache(
                update.session_id,
                CachedSessionMeta {
                    version: update.version,
                    instance: update.instance,
                    valid_prefix_bytes: update.valid_prefix_bytes,
                    dropped_prefix_messages: update.dropped_prefix_messages,
                    covered_until: update.covered_until,
                    compaction_line_count: update.compaction_line_count,
                    fingerprint: FileFingerprint::from_meta(&post_meta),
                },
            );
        } else {
            self.drop_cache(update.session_id);
        }
    }

    fn put_cache(&self, session_id: &str, entry: CachedSessionMeta) {
        const MAX_META_CACHE_ENTRIES: usize = 4096;
        let mut guard = self.meta_cache.lock();
        if guard.len() >= MAX_META_CACHE_ENTRIES && !guard.contains_key(session_id) {
            if let Some(victim) = guard.keys().next().cloned() {
                guard.remove(&victim);
            }
        }
        guard.insert(session_id.to_string(), entry);
    }

    fn drop_cache(&self, session_id: &str) {
        let mut guard = self.meta_cache.lock();
        guard.remove(session_id);
    }

    pub fn put_artifact(
        &self,
        session_id: &str,
        tool_name: &str,
        content: &str,
    ) -> SessionStoreResult<SessionPutArtifactResponse> {
        self.put_artifact_with_cancel(session_id, tool_name, content, &CancelToken::new())
    }

    pub fn put_artifact_with_cancel(
        &self,
        session_id: &str,
        tool_name: &str,
        content: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<SessionPutArtifactResponse> {
        validate_session_id(session_id)?;
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session put_artifact cancelled".to_string(),
            ));
        }
        let _lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        artifacts::put_session_artifact(
            &self.data_dir,
            session_id,
            tool_name,
            content,
            self.fsync,
            self.max_session_artifacts,
            self.max_session_artifact_bytes,
        )
    }

    pub fn read_artifact(
        &self,
        session_id: &str,
        artifact_id: &str,
        offset_bytes: usize,
        max_bytes: Option<usize>,
    ) -> SessionStoreResult<SessionReadArtifactResponse> {
        self.read_artifact_with_cancel(
            session_id,
            artifact_id,
            offset_bytes,
            max_bytes,
            &CancelToken::new(),
        )
    }

    pub fn read_artifact_with_cancel(
        &self,
        session_id: &str,
        artifact_id: &str,
        offset_bytes: usize,
        max_bytes: Option<usize>,
        cancel: &CancelToken,
    ) -> SessionStoreResult<SessionReadArtifactResponse> {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session read_artifact cancelled".to_string(),
            ));
        }
        artifacts::read_session_artifact(
            &self.data_dir,
            session_id,
            artifact_id,
            offset_bytes,
            max_bytes,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_wait_honors_cooperative_cancellation() {
        let dir = std::env::temp_dir().join(format!("corin_lock_cancel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = SessionPluginConfig::new(dir.to_string_lossy()).with_fsync(false);
        let s1 = JsonlSessionStore::open(&cfg).unwrap();
        let s2 = JsonlSessionStore::open(&cfg).unwrap();

        let lock_path = s1.session_lock_path("held-sess");
        let _held = acquire_exclusive_lock(&lock_path, &CancelToken::new()).unwrap();

        let cancel = CancelToken::new();
        let cancel_trigger = cancel.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            cancel_trigger.cancel();
        });
        let err = s2.load_with_cancel("held-sess", &cancel).unwrap_err();
        handle.join().unwrap();
        assert!(
            matches!(err, SessionStoreError::Cancelled(_)),
            "expected Cancelled while waiting on held OS lock, got {err:?}"
        );
        drop(_held);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
