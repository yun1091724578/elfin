//! Append-only JSONL session storage engine with O(delta) writes, cross-process OS file locks,
//! optimistic CAS (`expected_version`), lock-protected metadata caching, SHA-256 safe filename
//! encoding, and fail-closed corruption detection.

use crate::config::{validate_config, SessionPluginConfig};
pub use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::acquire_exclusive_lock;
use cordis::core::CancelToken;
use elfin_ir::{
    CompactionCheckpoint, Message, SessionAppend, SessionForkResponse, SessionRecord,
    SessionRepairResponse,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

pub const JSONL_SCHEMA_VERSION: u16 = 1;
const MAX_SESSION_ID_BYTES: usize = 256;
const MAX_SLUG_BYTES: usize = 48;
const MAX_HEADER_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

impl FileFingerprint {
    fn from_meta(meta: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            created: meta.created().ok(),
            #[cfg(unix)]
            ino: meta.ino(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedSessionMeta {
    version: u64,
    valid_prefix_bytes: usize,
    fingerprint: FileFingerprint,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JournalLine {
    Header {
        v: u16,
        session_id: String,
    },
    Append {
        v: u16,
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_explicit_option"
        )]
        set_system_prompt: Option<Option<String>>,
        #[serde(default)]
        messages: Vec<Message>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_explicit_option"
        )]
        set_compaction: Option<Option<CompactionCheckpoint>>,
    },
}

fn deserialize_explicit_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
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
            Some((parsed, fp)) => {
                if !parsed.had_salvaged_tail {
                    self.put_cache(
                        session_id,
                        CachedSessionMeta {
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
                let mut file = OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .map_err(|e| map_io_err("open session file for repair", &path, e))?;
                file.set_len(parsed.valid_prefix_bytes as u64)
                    .map_err(|e| map_io_err("truncate torn session tail", &path, e))?;
                file.flush()
                    .map_err(|e| map_io_err("flush repaired session file", &path, e))?;
                if self.fsync {
                    file.sync_data()
                        .map_err(|e| map_io_err("fsync repaired session file", &path, e))?;
                }
                drop(file);

                if let Ok(post_meta) = std::fs::metadata(&path) {
                    self.put_cache(
                        session_id,
                        CachedSessionMeta {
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

        let existing_state: Option<(u64, usize, bool)> = match stat_meta {
            None => {
                self.drop_cache(session_id);
                None
            }
            Some(meta) => {
                let fp = FileFingerprint::from_meta(&meta);
                if let Some(cached) = self.get_matching_cache(session_id, &fp) {
                    Some((cached.version, cached.valid_prefix_bytes, false))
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

        let current_version = existing_state.map_or(0, |(v, _, _)| v);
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
        };
        let mut append_json = serde_json::to_string(&append_line).map_err(|e| {
            SessionStoreError::Corrupt(format!("failed to serialize session append: {e}"))
        })?;
        append_json.push('\n');

        let new_valid_prefix_bytes = if let Some((_, valid_prefix_bytes, had_salvaged_tail)) =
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
                file.flush()?;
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
            if let Err(e) = file.write_all(&buf).and_then(|_| file.flush()) {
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
                    if let Err(io_err) = direct.write_all(&buf).and_then(|_| direct.flush()) {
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
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(map_io_err("remove session file", &path, e)),
        }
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
            set_system_prompt: source.system_prompt.map(Some),
            messages,
            set_compaction: kept_compaction.map(Some),
        };
        let version = self.append_with_cancel(target_session_id, 0, delta, cancel)?;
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
        let entries = self.scan_session_entries(cancel)?;
        let mut ids: Vec<String> = entries.into_iter().map(|(id, _, _, _)| id).collect();
        ids.sort();
        Ok(ids)
    }

    pub fn session_count(&self) -> SessionStoreResult<usize> {
        self.session_count_with_cancel(&CancelToken::new())
    }

    pub fn session_count_with_cancel(&self, cancel: &CancelToken) -> SessionStoreResult<usize> {
        Ok(self.scan_session_entries(cancel)?.len())
    }

    pub fn evict_idle(&self, protected_ids: &HashSet<String>) -> SessionStoreResult<bool> {
        self.evict_idle_with_cancel(protected_ids, &CancelToken::new())
    }

    pub fn evict_idle_with_cancel(
        &self,
        protected_ids: &HashSet<String>,
        cancel: &CancelToken,
    ) -> SessionStoreResult<bool> {
        let mut candidates: Vec<(SystemTime, u64, String, PathBuf)> = self
            .scan_session_entries(cancel)?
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
                Ok(()) => return Ok(true),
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
        let guard = self.meta_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(session_id)
            .filter(|entry| entry.fingerprint == *fp)
            .cloned()
    }

    fn put_cache(&self, session_id: &str, entry: CachedSessionMeta) {
        const MAX_META_CACHE_ENTRIES: usize = 4096;
        let mut guard = self.meta_cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_META_CACHE_ENTRIES && !guard.contains_key(session_id) {
            if let Some(victim) = guard.keys().next().cloned() {
                guard.remove(&victim);
            }
        }
        guard.insert(session_id.to_string(), entry);
    }

    fn drop_cache(&self, session_id: &str) {
        let mut guard = self.meta_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(session_id);
    }

    fn scan_session_entries(
        &self,
        cancel: &CancelToken,
    ) -> SessionStoreResult<Vec<(String, PathBuf, SystemTime, u64)>> {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session directory scan cancelled".to_string(),
            ));
        }
        let read_dir = std::fs::read_dir(&self.data_dir)
            .map_err(|e| map_io_err("read session data_dir", &self.data_dir, e))?;
        let mut out = Vec::new();
        for entry in read_dir {
            if cancel.is_cancelled() {
                return Err(SessionStoreError::Cancelled(
                    "session directory scan cancelled".to_string(),
                ));
            }
            let entry =
                entry.map_err(|e| map_io_err("iterate session data_dir", &self.data_dir, e))?;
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
            let lock_path = self.data_dir.join(format!("{stem}.lock"));
            let _lock = acquire_exclusive_lock(&lock_path, cancel)?;
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(map_io_err("stat session file", &path, e)),
            };
            if !meta.is_file() {
                continue;
            }
            if meta.len() == 0 {
                continue;
            }
            let sid = match read_header_session_id(&path) {
                Ok(Some(id)) => id,
                Ok(None) => continue,
                Err(err) => return Err(err),
            };
            if encode_session_filename(&sid) != name {
                return Err(SessionStoreError::Corrupt(format!(
                    "session file `{}` header session_id `{sid}` does not match canonical filename `{}`",
                    path.display(),
                    encode_session_filename(&sid)
                )));
            }
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((sid, path, mtime, meta.len()));
        }
        Ok(out)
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
                JournalLine::Header { v, session_id } => {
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
}

fn read_header_session_id(path: &Path) -> SessionStoreResult<Option<String>> {
    use std::io::{BufRead, BufReader, Read};
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(map_io_err("open session header", path, e)),
    };
    let mut reader = BufReader::new(file.take(MAX_HEADER_LINE_BYTES as u64 + 1));
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).map_err(|e| {
        if e.kind() == ErrorKind::InvalidData {
            SessionStoreError::Corrupt(format!(
                "session file `{}` header is not valid UTF-8: {e}",
                path.display()
            ))
        } else {
            map_io_err("read session header", path, e)
        }
    })?;
    if n == 0 {
        return Err(SessionStoreError::Corrupt(format!(
            "session file `{}` is empty",
            path.display()
        )));
    }
    if n > MAX_HEADER_LINE_BYTES || !first_line.ends_with('\n') {
        return Err(SessionStoreError::Corrupt(format!(
            "session file `{}` header is truncated or exceeds {MAX_HEADER_LINE_BYTES} bytes",
            path.display()
        )));
    }
    let trimmed = first_line.trim_end_matches(['\r', '\n']);
    match serde_json::from_str::<JournalLine>(trimmed) {
        Ok(JournalLine::Header {
            v: JSONL_SCHEMA_VERSION,
            session_id,
        }) => Ok(Some(session_id)),
        Ok(_) => Err(SessionStoreError::Corrupt(format!(
            "session file `{}` first line is not a v{JSONL_SCHEMA_VERSION} header",
            path.display()
        ))),
        Err(e) => Err(SessionStoreError::Corrupt(format!(
            "session file `{}` header is corrupt JSON: {e}",
            path.display()
        ))),
    }
}

fn map_io_err(op: &str, path: &Path, err: std::io::Error) -> SessionStoreError {
    SessionStoreError::Io(format!("{op} `{}` failed: {err}", path.display()))
}

pub(crate) fn validate_session_id(session_id: &str) -> SessionStoreResult<()> {
    if session_id.trim().is_empty() {
        return Err(SessionStoreError::BadRequest(
            "session_id must not be empty".to_string(),
        ));
    }
    if session_id.len() > MAX_SESSION_ID_BYTES {
        return Err(SessionStoreError::BadRequest(format!(
            "session_id exceeds maximum length of {MAX_SESSION_ID_BYTES} bytes"
        )));
    }
    if session_id.contains('\0') {
        return Err(SessionStoreError::BadRequest(
            "session_id must not contain NUL bytes".to_string(),
        ));
    }
    Ok(())
}

fn encode_session_stem(session_id: &str) -> String {
    let slug: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(MAX_SLUG_BYTES)
        .collect();
    let digest = sha256(session_id.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("sess_{slug}_{hex}")
}

/// Encode any valid `session_id` into a safe, fixed-prefix, ASCII-only filename <= 87 bytes:
/// `sess_<ascii_slug_up_to_48>_<sha256_prefix_32hex>.jsonl`.
/// Immune to path traversal, Windows reserved device names, and case-insensitive FS collisions.
pub fn encode_session_filename(session_id: &str) -> String {
    format!("{}.jsonl", encode_session_stem(session_id))
}

/// Minimal, zero-dependency FIPS 180-4 SHA-256 implementation for collision-resistant filenames.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = msg.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(digest: [u8; 32]) -> String {
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            hex_of(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_of(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_of(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn filename_encoding_is_safe_case_distinct_and_bounded() {
        let f_upper = encode_session_filename("CaseSess");
        let f_lower = encode_session_filename("casesess");
        assert_ne!(f_upper, f_lower, "Windows/macOS case collision prevented");

        let traversal = encode_session_filename("../../CON/evil\tname");
        assert!(traversal.starts_with("sess_"));
        assert!(traversal.ends_with(".jsonl"));
        assert!(!traversal.contains('/') && !traversal.contains('\\') && !traversal.contains(".."));

        let long_id = "x".repeat(256);
        let long_name = encode_session_filename(&long_id);
        assert!(
            long_name.len() <= 96,
            "filename too long: {}",
            long_name.len()
        );
    }

    #[test]
    fn lock_wait_honors_cooperative_cancellation() {
        let dir = std::env::temp_dir().join(format!("cordis_lock_cancel_{}", std::process::id()));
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
