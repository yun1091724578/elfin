//! Append-only JSONL session storage engine with O(delta) writes, cross-process OS file locks,
//! optimistic CAS (`expected_version`), lock-protected metadata caching, SHA-256 safe filename
//! encoding, content-addressed per-session artifact storage, and fail-closed corruption detection.

mod artifacts;
mod codec;
mod index;
mod upgrade;

pub use artifacts::{
    compute_artifact_id, DEFAULT_READ_ARTIFACT_BYTES, MAX_ARTIFACT_BYTES, MAX_READ_ARTIFACT_BYTES,
};
pub(crate) use codec::sha256;
pub(crate) use codec::validate_session_id;
pub use codec::{encode_session_filename, JSONL_SCHEMA_VERSION};

use crate::config::{validate_config, SessionPluginConfig};
pub use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::acquire_exclusive_lock;
use codec::{encode_session_stem, map_io_err, FileFingerprint, JournalLine};
use corin::core::sync::Mutex;
use corin::core::CancelToken;
use elfin_ir::{
    SessionAppend, SessionForkResponse, SessionPutArtifactResponse, SessionReadArtifactResponse,
    SessionRecord, SessionRepairResponse,
};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone)]
struct CachedSessionMeta {
    instance: Option<u64>,
    version: u64,
    valid_prefix_bytes: usize,
    fingerprint: FileFingerprint,
}

struct ParsedJournal {
    record: SessionRecord,
    valid_prefix_bytes: usize,
    had_salvaged_tail: bool,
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
                std::fs::create_dir_all(&raw_dir).map_err(|e| {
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
        let _lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);
        match self.read_journal_locked(&path, session_id, self.salvage_truncated_tail, cancel)? {
            Some((mut parsed, mut fp)) => {
                if parsed.record.instance.is_none() {
                    let id = SessionRecord::new_instance();
                    let tail = fp.len as usize - parsed.valid_prefix_bytes;
                    fp = upgrade::stamp(&path, id, self.max_file_bytes, self.fsync, cancel)?;
                    parsed.record.instance = Some(id);
                    parsed.valid_prefix_bytes = fp.len as usize - tail;
                }
                if !parsed.had_salvaged_tail {
                    self.put_cache(
                        session_id,
                        CachedSessionMeta {
                            instance: parsed.record.instance,
                            version: parsed.record.version,
                            valid_prefix_bytes: parsed.valid_prefix_bytes,
                            fingerprint: fp,
                        },
                    );
                } else {
                    self.drop_cache(session_id);
                }
                Ok(Some(parsed.record))
            }
            None => {
                self.drop_cache(session_id);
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
        let _lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.is_file() && meta.len() == 0 {
                std::fs::remove_file(&path)
                    .map_err(|e| map_io_err("remove empty session debris", &path, e))?;
                self.drop_cache(session_id);
                return Ok(SessionRepairResponse {
                    existed: true,
                    repaired: true,
                    recovered_version: 0,
                    truncated_bytes: 0,
                });
            }
        }
        match self.read_journal_locked(&path, session_id, true, cancel)? {
            None => {
                self.drop_cache(session_id);
                Ok(SessionRepairResponse {
                    existed: false,
                    repaired: false,
                    recovered_version: 0,
                    truncated_bytes: 0,
                })
            }
            Some((parsed, fp)) => {
                if !parsed.had_salvaged_tail {
                    self.put_cache(
                        session_id,
                        CachedSessionMeta {
                            instance: parsed.record.instance,
                            version: parsed.record.version,
                            valid_prefix_bytes: parsed.valid_prefix_bytes,
                            fingerprint: fp,
                        },
                    );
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
                    self.put_cache(
                        session_id,
                        CachedSessionMeta {
                            instance: parsed.record.instance,
                            version: parsed.record.version,
                            valid_prefix_bytes: parsed.valid_prefix_bytes,
                            fingerprint: FileFingerprint::from_meta(&post_meta),
                        },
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
        let existing_state: Option<(u64, usize, bool, Option<u64>)> = match stat_meta {
            None => {
                self.drop_cache(session_id);
                None
            }
            Some(meta) => {
                let fp = FileFingerprint::from_meta(&meta);
                if let Some(cached) = self.get_matching_cache(session_id, &fp) {
                    Some((
                        cached.version,
                        cached.valid_prefix_bytes,
                        false,
                        cached.instance,
                    ))
                } else {
                    match self.read_journal_locked(
                        &path,
                        session_id,
                        self.salvage_truncated_tail,
                        cancel,
                    )? {
                        Some((parsed, read_fp)) => {
                            if !parsed.had_salvaged_tail {
                                self.put_cache(
                                    session_id,
                                    CachedSessionMeta {
                                        instance: parsed.record.instance,
                                        version: parsed.record.version,
                                        valid_prefix_bytes: parsed.valid_prefix_bytes,
                                        fingerprint: read_fp,
                                    },
                                );
                            }
                            Some((
                                parsed.record.version,
                                parsed.valid_prefix_bytes,
                                parsed.had_salvaged_tail,
                                parsed.record.instance,
                            ))
                        }
                        None => {
                            self.drop_cache(session_id);
                            None
                        }
                    }
                }
            }
        };

        let instance = match existing_state {
            Some((_, _, _, saved)) if delta.instance.is_some() && saved != delta.instance => {
                return Err(SessionStoreError::Busy(format!(
                    "session {session_id} was replaced"
                )))
            }
            Some((_, _, _, saved)) => saved,
            None => Some(delta.instance.unwrap_or_else(SessionRecord::new_instance)),
        };
        let current_version = existing_state.map_or(0, |(v, ..)| v);
        if current_version != expected_version {
            return Err(SessionStoreError::Busy(format!(
                "optimistic concurrency conflict on session `{session_id}`: expected version {expected_version}, found {current_version}"
            )));
        }

        let new_version = expected_version.saturating_add(1);
        let append_line = JournalLine::Append {
            v: JSONL_SCHEMA_VERSION,
            version: new_version,
            set_system_prompt: delta.set_system_prompt,
            messages: delta.messages,
            set_compaction: delta.set_compaction,
            set_usage_checkpoint: delta.set_usage_checkpoint,
        };
        let mut append_json = serde_json::to_string(&append_line).map_err(|e| {
            SessionStoreError::Corrupt(format!("failed to serialize session append: {e}"))
        })?;
        append_json.push('\n');

        let new_valid_prefix_bytes = if let Some((_, valid_prefix_bytes, had_salvaged_tail, _)) =
            existing_state
        {
            let next_bytes = valid_prefix_bytes.saturating_add(append_json.len());
            if next_bytes > self.max_file_bytes {
                return Err(SessionStoreError::Io(format!(
                    "session `{session_id}` would exceed max_session_file_bytes ({})",
                    self.max_file_bytes
                )));
            }
            if had_salvaged_tail {
                let file = OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .map_err(|e| map_io_err("open for tail truncate", &path, e))?;
                file.set_len(valid_prefix_bytes as u64)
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
                if file.set_len(valid_prefix_bytes as u64).is_err() {
                    drop(file);
                    if let Ok(trunc_file) = OpenOptions::new().write(true).open(&path) {
                        let _ = trunc_file.set_len(valid_prefix_bytes as u64);
                    }
                }
                self.drop_cache(session_id);
                return Err(map_io_err("append journal line", &path, e));
            }
            next_bytes
        } else {
            let header = JournalLine::Header {
                instance,
                v: JSONL_SCHEMA_VERSION,
                session_id: session_id.to_string(),
            };
            let mut header_json = serde_json::to_string(&header).map_err(|e| {
                SessionStoreError::Corrupt(format!("failed to serialize session header: {e}"))
            })?;
            header_json.push('\n');
            let total = header_json.len().saturating_add(append_json.len());
            if total > self.max_file_bytes {
                return Err(SessionStoreError::Io(format!(
                    "initial write for session `{session_id}` exceeds max_session_file_bytes ({})",
                    self.max_file_bytes
                )));
            }
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(SessionStoreError::Busy(format!(
                    "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
                )));
            }
            // Write header + initial append into a hidden sibling temp file and publish exclusively
            // via hard_link so a crash mid-create never leaves 0-byte debris AND an external writer
            // or dangling symlink can never be silently overwritten.
            static INIT_TMP_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let stem = encode_session_stem(session_id);
            let pid = std::process::id();
            let (tmp_path, mut file) = {
                let mut opened = None;
                for _ in 0..32 {
                    let seq = INIT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let candidate = self.data_dir.join(format!(".tmp.{stem}.{pid}.{seq}"));
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&candidate)
                    {
                        Ok(f) => {
                            opened = Some((candidate, f));
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                        Err(e) => {
                            return Err(map_io_err("create temp session file", &candidate, e))
                        }
                    }
                }
                opened.ok_or_else(|| {
                    SessionStoreError::Io(format!(
                        "exhausted temp session file retries for `{session_id}`"
                    ))
                })?
            };
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(header_json.as_bytes());
            buf.extend_from_slice(append_json.as_bytes());
            if let Err(e) = file.write_all(&buf) {
                drop(file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(map_io_err("write initial session file", &tmp_path, e));
            }
            if self.fsync {
                if let Err(e) = file.sync_data() {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(map_io_err("fsync initial session file", &tmp_path, e));
                }
            }
            drop(file);
            match std::fs::hard_link(&tmp_path, &path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&tmp_path);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(SessionStoreError::Busy(format!(
                        "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
                    )));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Unsupported | ErrorKind::PermissionDenied
                    ) =>
                {
                    let _ = std::fs::remove_file(&tmp_path);
                    let mut direct = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .map_err(|err| {
                            if err.kind() == ErrorKind::AlreadyExists {
                                SessionStoreError::Busy(format!(
                                    "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
                                ))
                            } else {
                                map_io_err("commit initial session file", &path, err)
                            }
                        })?;
                    if let Err(io_err) = direct.write_all(&buf) {
                        drop(direct);
                        let _ = std::fs::remove_file(&path);
                        return Err(map_io_err("commit initial session file", &path, io_err));
                    }
                    if self.fsync {
                        if let Err(io_err) = direct.sync_data() {
                            drop(direct);
                            let _ = std::fs::remove_file(&path);
                            return Err(map_io_err("fsync initial session file", &path, io_err));
                        }
                    }
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(map_io_err("commit initial session file", &path, e));
                }
            }
            total
        };

        if let Ok(post_meta) = std::fs::metadata(&path) {
            self.put_cache(
                session_id,
                CachedSessionMeta {
                    version: new_version,
                    instance,
                    valid_prefix_bytes: new_valid_prefix_bytes,
                    fingerprint: FileFingerprint::from_meta(&post_meta),
                },
            );
        } else {
            self.drop_cache(session_id);
        }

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
        let _lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        self.drop_cache(session_id);
        let path = self.session_path(session_id);
        let removed = match std::fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(map_io_err("remove session file", &path, e)),
        };
        artifacts::remove_session_artifacts(&self.data_dir, session_id);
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

    /// Fork an existing session into a brand-new `target_session_id` (optionally truncating to
    /// `up_to_message_count`), failing with `Busy` if the target already exists.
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
        let source = self
            .load_with_cancel(source_session_id, cancel)?
            .ok_or_else(|| {
                SessionStoreError::BadRequest(format!(
                    "source session `{source_session_id}` does not exist"
                ))
            })?;
        let mut messages = source.messages;
        if let Some(limit) = up_to_message_count {
            messages.truncate(limit);
            elfin_ir::validate_safe_session_prefix(&messages)
                .map_err(SessionStoreError::BadRequest)?;
        }
        let message_count = messages.len();
        let kept_compaction = source.compaction.filter(|cp| {
            (cp.covered_until > 0 || cp.pruned_until > 0)
                && cp.covered_until <= message_count
                && cp.pruned_until <= message_count
        });
        let delta = SessionAppend {
            instance: None,
            set_system_prompt: source.system_prompt.map(Some),
            messages,
            set_compaction: kept_compaction.map(Some),
            set_usage_checkpoint: None,
        };
        let version = self.append_with_cancel(target_session_id, 0, delta, cancel)?;
        if let Err(err) =
            artifacts::copy_session_artifacts(&self.data_dir, source_session_id, target_session_id)
        {
            let _ = self.reset_with_cancel(target_session_id, cancel);
            return Err(err);
        }
        Ok(SessionForkResponse {
            version,
            message_count,
        })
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
        let _lock = acquire_exclusive_lock(&self.session_lock_path(session_id), cancel)?;
        let path = self.session_path(session_id);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => Ok(meta.len() > 0),
            Ok(_) => Err(SessionStoreError::Corrupt(format!(
                "session path `{}` is not a regular file",
                path.display()
            ))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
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
            let _lock = acquire_exclusive_lock(&self.session_lock_path(&sid), cancel)?;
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
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(map_io_err("stat idle session candidate", &victim_path, e)),
            }
            self.drop_cache(&sid);
            match std::fs::remove_file(&victim_path) {
                Ok(()) => {
                    artifacts::remove_session_artifacts(&self.data_dir, &sid);
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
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

    fn read_journal_locked(
        &self,
        path: &Path,
        expected_session_id: &str,
        salvage_tail: bool,
        cancel: &CancelToken,
    ) -> SessionStoreResult<Option<(ParsedJournal, FileFingerprint)>> {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session read cancelled".to_string(),
            ));
        }
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(map_io_err("stat session file", path, e)),
        };
        if !meta.is_file() {
            return Err(SessionStoreError::Corrupt(format!(
                "session path `{}` is not a regular file",
                path.display()
            )));
        }
        if meta.len() > self.max_file_bytes as u64 {
            return Err(SessionStoreError::Corrupt(format!(
                "session file `{}` is {} bytes, exceeding max_session_file_bytes ({})",
                path.display(),
                meta.len(),
                self.max_file_bytes
            )));
        }
        let fp = FileFingerprint::from_meta(&meta);
        let raw_bytes =
            std::fs::read(path).map_err(|e| map_io_err("read session file", path, e))?;
        if raw_bytes.is_empty() {
            return Err(SessionStoreError::Corrupt(format!(
                "session file `{}` is empty (missing header)",
                path.display()
            )));
        }

        let mut record = SessionRecord::default();
        let mut saw_header = false;
        let mut expected_next_ver = 1u64;
        let mut valid_prefix_bytes = 0usize;
        let mut had_salvaged_tail = false;

        let mut offset = 0usize;
        let total_len = raw_bytes.len();
        let mut line_no = 0usize;
        while offset < total_len {
            if cancel.is_cancelled() {
                return Err(SessionStoreError::Cancelled(
                    "session parse cancelled".to_string(),
                ));
            }
            line_no += 1;
            let remaining = &raw_bytes[offset..];
            let (line_bytes, line_total_bytes, has_newline) =
                match remaining.iter().position(|&b| b == b'\n') {
                    Some(nl) => (&remaining[..nl], nl + 1, true),
                    None => (remaining, remaining.len(), false),
                };
            let trimmed_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
            let is_last_line = offset + line_total_bytes == total_len;

            if trimmed_bytes.is_empty() {
                if is_last_line && saw_header && salvage_tail {
                    had_salvaged_tail = true;
                    break;
                }
                return Err(SessionStoreError::Corrupt(format!(
                    "session file `{}` has unexpected blank line at line {line_no}",
                    path.display()
                )));
            }

            if !has_newline {
                if is_last_line && saw_header && salvage_tail {
                    had_salvaged_tail = true;
                    break;
                }
                return Err(SessionStoreError::Corrupt(format!(
                    "session file `{}` line {line_no} is missing trailing newline",
                    path.display()
                )));
            }

            let trimmed = match std::str::from_utf8(trimmed_bytes) {
                Ok(s) => s,
                Err(e) => {
                    if is_last_line && saw_header && salvage_tail {
                        had_salvaged_tail = true;
                        break;
                    }
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` line {line_no} is not valid UTF-8: {e}",
                        path.display()
                    )));
                }
            };

            let parsed: JournalLine = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    if is_last_line && saw_header && salvage_tail {
                        had_salvaged_tail = true;
                        break;
                    }
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` line {line_no} is corrupt JSON: {e}",
                        path.display()
                    )));
                }
            };

            match parsed {
                JournalLine::Header {
                    v,
                    session_id,
                    instance,
                } => {
                    record.instance = instance;
                    if saw_header || line_no != 1 {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` has duplicate header at line {line_no}",
                            path.display()
                        )));
                    }
                    if v != JSONL_SCHEMA_VERSION {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` has unsupported schema version {v}",
                            path.display()
                        )));
                    }
                    if session_id != expected_session_id {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` header session_id `{session_id}` does not match requested `{expected_session_id}`",
                            path.display()
                        )));
                    }
                    saw_header = true;
                }
                JournalLine::Append {
                    v,
                    version,
                    set_system_prompt,
                    messages,
                    set_compaction,
                    set_usage_checkpoint,
                } => {
                    if !saw_header {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` missing header before append at line {line_no}",
                            path.display()
                        )));
                    }
                    if v != JSONL_SCHEMA_VERSION {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` line {line_no} has unsupported schema version {v}",
                            path.display()
                        )));
                    }
                    if version != expected_next_ver {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` line {line_no} expected version {expected_next_ver}, found {version}",
                            path.display()
                        )));
                    }
                    expected_next_ver = expected_next_ver.saturating_add(1);
                    record.version = version;
                    if let Some(prompt) = set_system_prompt {
                        record.system_prompt = prompt;
                    }
                    if let Some(compaction) = set_compaction {
                        record.compaction = compaction;
                    }
                    if let Some(uc) = set_usage_checkpoint {
                        record.usage_checkpoint = uc;
                    }
                    record.messages.extend(messages);
                }
            }

            offset += line_total_bytes;
            valid_prefix_bytes = offset;
        }

        if !saw_header {
            return Err(SessionStoreError::Corrupt(format!(
                "session file `{}` missing valid header",
                path.display()
            )));
        }

        Ok(Some((
            ParsedJournal {
                record,
                valid_prefix_bytes,
                had_salvaged_tail,
            },
            fp,
        )))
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
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session put_artifact cancelled".to_string(),
            ));
        }
        artifacts::put_session_artifact(&self.data_dir, session_id, tool_name, content)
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
