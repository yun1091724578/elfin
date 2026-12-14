//! Locked JSONL journal reader & strict fail-closed parser supporting both legacy/incremental
//! `Header + Append*` streams and vacuumed `Header + Snapshot + Append*` streams.

use super::codec::{
    has_valid_dropped_prefix_compaction, map_io_err, FileFingerprint, JournalLine,
    JSONL_SCHEMA_VERSION, UPGRADE_HEADER_HEADROOM_BYTES,
};
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_ir::{Message, SessionRecord};
use std::io::ErrorKind;
use std::path::Path;

/// Upper bound on `dropped_prefix_messages` accepted from a persisted `Snapshot` line so a corrupt
/// or crafted journal cannot trigger unbounded memory allocation during `load()`.
pub(crate) const MAX_VACUUMED_PREFIX_MESSAGES: usize = 1_000_000;

pub(crate) struct ParsedJournal {
    pub(crate) record: SessionRecord,
    pub(crate) valid_prefix_bytes: usize,
    pub(crate) had_salvaged_tail: bool,
    pub(crate) dropped_prefix_messages: usize,
    pub(crate) compaction_line_count: usize,
    pub(crate) append_line_count: usize,
}

pub(crate) fn read_journal_locked(
    path: &Path,
    expected_session_id: &str,
    max_file_bytes: usize,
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
    let max_readable_bytes = max_file_bytes.saturating_add(UPGRADE_HEADER_HEADROOM_BYTES);
    if meta.len() > max_readable_bytes as u64 {
        return Err(SessionStoreError::Corrupt(format!(
            "session file `{}` is {} bytes, exceeding max_session_file_bytes ({max_file_bytes})",
            path.display(),
            meta.len(),
        )));
    }
    let fp = FileFingerprint::from_meta(&meta);
    let raw_bytes = std::fs::read(path).map_err(|e| map_io_err("read session file", path, e))?;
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
    let mut dropped_prefix_messages = 0usize;
    let mut compaction_line_count = 0usize;
    let mut append_line_count = 0usize;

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
            JournalLine::Snapshot {
                v,
                version,
                system_prompt,
                dropped_prefix_messages: dropped,
                messages,
                compaction,
                usage_checkpoint,
                recovery,
            } => {
                if !saw_header || line_no != 2 {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` snapshot must appear immediately after header (found at line {line_no})",
                        path.display()
                    )));
                }
                if v != JSONL_SCHEMA_VERSION {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` line {line_no} has unsupported schema version {v}",
                        path.display()
                    )));
                }
                if version == 0 {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` line {line_no} has invalid snapshot version 0",
                        path.display()
                    )));
                }
                if dropped > MAX_VACUUMED_PREFIX_MESSAGES {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` line {line_no} dropped_prefix_messages ({dropped}) exceeds limit ({MAX_VACUUMED_PREFIX_MESSAGES})",
                        path.display()
                    )));
                }
                if !has_valid_dropped_prefix_compaction(dropped, compaction.as_ref()) {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` line {line_no} has dropped_prefix_messages ({dropped}) without a covering compaction checkpoint",
                        path.display()
                    )));
                }
                expected_next_ver = version.saturating_add(1);
                record.version = version;
                record.system_prompt = system_prompt;
                if compaction.is_some() {
                    compaction_line_count = compaction_line_count.saturating_add(1);
                }
                record.compaction = compaction;
                record.usage_checkpoint = usage_checkpoint;
                record.recovery = recovery;
                dropped_prefix_messages = dropped;
                record
                    .messages
                    .reserve(dropped.saturating_add(messages.len()));
                for _ in 0..dropped {
                    record.messages.push(Message::User {
                        content: Vec::new(),
                        timestamp: 0,
                        synthetic: true,
                    });
                }
                record.messages.extend(messages);
            }
            JournalLine::Append {
                v,
                version,
                set_system_prompt,
                messages,
                set_compaction,
                set_usage_checkpoint,
                set_recovery,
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
                append_line_count = append_line_count.saturating_add(1);
                record.version = version;
                if let Some(prompt) = set_system_prompt {
                    record.system_prompt = prompt;
                }
                if let Some(compaction) = set_compaction {
                    compaction_line_count = compaction_line_count.saturating_add(1);
                    record.compaction = compaction;
                }
                if let Some(uc) = set_usage_checkpoint {
                    record.usage_checkpoint = uc;
                }
                if let Some(recovery) = set_recovery {
                    record.recovery = recovery;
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
    if !has_valid_dropped_prefix_compaction(dropped_prefix_messages, record.compaction.as_ref()) {
        return Err(SessionStoreError::Corrupt(format!(
            "session file `{}` has dropped_prefix_messages ({dropped_prefix_messages}) without a covering compaction checkpoint",
            path.display()
        )));
    }

    Ok(Some((
        ParsedJournal {
            record,
            valid_prefix_bytes,
            had_salvaged_tail,
            dropped_prefix_messages,
            compaction_line_count,
            append_line_count,
        },
        fp,
    )))
}
