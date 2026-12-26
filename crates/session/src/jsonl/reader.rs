//! Locked streaming JSONL journal reader & strict fail-closed parser supporting both
//! `Header + Append*` streams and vacuumed `Header + Snapshot + Append*` streams.
//!
//! Supports two read modes without altering on-disk history:
//! - [`JournalReadMode::ActiveWindow`]: preserves 100% of raw append history on disk while
//!   streaming a zero-allocation prescan to discover the final valid `compaction.covered_until`
//!   and skipping deserialization of superseded `[0..covered_until]` message payloads in memory
//!   (replacing them with canonical [`Message::compacted_tombstone`] slots so active RAM scales
//!   strictly with the post-compaction working set);
//! - [`JournalReadMode::FullHistory`]: streams and materializes all messages (used by `/fork`,
//!   legacy text migration, and emergency disk-cap vacuum).

use super::codec::{
    deserialize_explicit_option, has_valid_dropped_prefix_compaction, map_io_err, FileFingerprint,
    JournalLine, JSONL_SCHEMA_VERSION, UPGRADE_HEADER_HEADROOM_BYTES,
};
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_ir::{
    CompactionCheckpoint, Message, SessionRecord, SessionRecoveryState, UsageCheckpoint,
};
use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::Deserialize;
use std::fmt;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::Path;

/// Upper bound on `dropped_prefix_messages` accepted from a persisted `Snapshot` line so a corrupt
/// or crafted journal cannot trigger unbounded memory allocation during `load()`.
pub(crate) const MAX_VACUUMED_PREFIX_MESSAGES: usize = 1_000_000;

/// Shrink reused streaming line scratch buffers back to this ceiling after parsing an oversized
/// line (e.g. a 90 KiB tool-output append) so one giant line never pins heap capacity.
const STREAM_LINE_BUF_SHRINK_CAP: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalReadMode {
    /// Skip deserializing superseded `[0..covered_until]` payloads in memory while keeping disk
    /// history completely intact and authoritative indices 100% invariant.
    ActiveWindow,
    /// Materialize every message payload on disk (required by `/fork`, migration, and vacuum).
    FullHistory,
}

pub(crate) struct ParsedJournal {
    pub(crate) record: SessionRecord,
    pub(crate) valid_prefix_bytes: usize,
    pub(crate) had_salvaged_tail: bool,
    pub(crate) dropped_prefix_messages: usize,
    pub(crate) in_memory_skipped_prefix: usize,
    pub(crate) compaction_line_count: usize,
    pub(crate) append_line_count: usize,
}

/// Zero-allocation serde counter for a JSON array of messages (`SeqAccess<IgnoredAny>`).
#[derive(Default)]
struct CountOnlyMessages(usize);

impl<'de> Deserialize<'de> for CountOnlyMessages {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CountVisitor;
        impl<'de> Visitor<'de> for CountVisitor {
            type Value = CountOnlyMessages;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON array of messages")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut count = 0usize;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    count = count.saturating_add(1);
                }
                Ok(CountOnlyMessages(count))
            }
        }
        deserializer.deserialize_seq(CountVisitor)
    }
}

#[derive(Deserialize)]
struct CoveredUntilOnly {
    #[serde(default)]
    covered_until: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PrescanKind {
    Header,
    Snapshot,
    Append,
}

/// Flat zero-buffering prescan line (intentionally NOT `#[serde(tag = "kind")]`, which would
/// force serde to buffer every message into `Content` on the heap). Streams directly into
/// [`CountOnlyMessages`] (`IgnoredAny`) with zero message-payload allocations.
#[derive(Deserialize)]
struct PrescanLine {
    kind: PrescanKind,
    #[serde(default)]
    dropped_prefix_messages: usize,
    #[serde(default)]
    messages: CountOnlyMessages,
    #[serde(default)]
    compaction: Option<CoveredUntilOnly>,
    #[serde(default, deserialize_with = "deserialize_explicit_option")]
    set_compaction: Option<Option<CoveredUntilOnly>>,
}

/// Flat zero-buffering schema-validating line parser for lines falling completely inside the
/// skipped `[0..skip_until]` prefix: validates framing, version, and metadata while discarding
/// message bodies directly via [`CountOnlyMessages`] (`IgnoredAny`) with zero heap buffering.
#[derive(Deserialize)]
struct SkippedJournalLine {
    kind: PrescanKind,
    v: u16,
    version: u64,
    #[serde(default)]
    system_prompt: Option<String>,
    #[serde(default, deserialize_with = "deserialize_explicit_option")]
    set_system_prompt: Option<Option<String>>,
    #[serde(default)]
    dropped_prefix_messages: usize,
    #[serde(default)]
    messages: CountOnlyMessages,
    #[serde(default)]
    compaction: Option<CompactionCheckpoint>,
    #[serde(default, deserialize_with = "deserialize_explicit_option")]
    set_compaction: Option<Option<CompactionCheckpoint>>,
    #[serde(default)]
    usage_checkpoint: Option<UsageCheckpoint>,
    #[serde(default, deserialize_with = "deserialize_explicit_option")]
    set_usage_checkpoint: Option<Option<UsageCheckpoint>>,
    #[serde(default)]
    recovery: SessionRecoveryState,
    #[serde(default)]
    set_recovery: Option<SessionRecoveryState>,
}

struct ActiveSkipPlan {
    skip_until: usize,
    line_msg_ends: Vec<usize>,
}

/// Zero-allocation streaming Pass 1 discovering the final effective `covered_until` and per-line
/// cumulative message endpoints. Any malformed line or torn tail falls back cleanly to `None`
/// (full Pass 2 parsing) so fail-closed error reporting and tail salvage stay 100% identical.
fn prescan_active_window(
    path: &Path,
    max_readable_bytes: usize,
    cancel: &CancelToken,
) -> SessionStoreResult<Option<ActiveSkipPlan>> {
    let file = std::fs::File::open(path).map_err(|e| map_io_err("open session file", path, e))?;
    let mut reader = BufReader::with_capacity(STREAM_LINE_BUF_SHRINK_CAP, file);
    let mut line_buf: Vec<u8> = Vec::with_capacity(8 * 1024);

    let mut offset = 0usize;
    let mut total_messages = 0usize;
    let mut disk_dropped = 0usize;
    let mut final_covered_until = 0usize;
    let mut line_msg_ends = Vec::new();

    loop {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session parse cancelled".to_string(),
            ));
        }
        line_buf.clear();
        if line_buf.capacity() > STREAM_LINE_BUF_SHRINK_CAP {
            line_buf.shrink_to(STREAM_LINE_BUF_SHRINK_CAP);
        }
        let remaining_budget = max_readable_bytes.saturating_sub(offset);
        let n = reader
            .by_ref()
            .take((remaining_budget.saturating_add(1)) as u64)
            .read_until(b'\n', &mut line_buf)
            .map_err(|e| map_io_err("read session file", path, e))?;
        if n == 0 {
            break;
        }
        offset = offset.saturating_add(n);
        if offset > max_readable_bytes || !line_buf.ends_with(b"\n") {
            return Ok(None);
        }
        let raw_line = &line_buf[..n - 1];
        let trimmed_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(trimmed) = std::str::from_utf8(trimmed_bytes) else {
            return Ok(None);
        };
        let Ok(parsed) = serde_json::from_str::<PrescanLine>(trimmed) else {
            return Ok(None);
        };
        match parsed.kind {
            PrescanKind::Header => {}
            PrescanKind::Snapshot => {
                if parsed.dropped_prefix_messages > MAX_VACUUMED_PREFIX_MESSAGES {
                    return Ok(None);
                }
                disk_dropped = parsed.dropped_prefix_messages;
                total_messages = parsed
                    .dropped_prefix_messages
                    .saturating_add(parsed.messages.0);
                final_covered_until = parsed.compaction.map_or(0, |c| c.covered_until);
            }
            PrescanKind::Append => {
                total_messages = total_messages.saturating_add(parsed.messages.0);
                if let Some(cp_opt) = parsed.set_compaction {
                    final_covered_until = cp_opt.map_or(0, |c| c.covered_until);
                }
            }
        }
        line_msg_ends.push(total_messages);
    }

    if final_covered_until > disk_dropped && final_covered_until <= total_messages {
        Ok(Some(ActiveSkipPlan {
            skip_until: final_covered_until,
            line_msg_ends,
        }))
    } else {
        Ok(None)
    }
}

enum StreamParseOutcome {
    Parsed(Box<ParsedJournal>),
    /// The prescanned `covered_until` landed on a `Message::ToolResult(_)` (invalid checkpoint
    /// boundary); fall back cleanly to `FullHistory` without skipping.
    InvalidSkipBoundary,
}

pub(crate) fn read_journal_locked(
    path: &Path,
    expected_session_id: &str,
    max_file_bytes: usize,
    salvage_tail: bool,
    mode: JournalReadMode,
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
    if meta.len() == 0 {
        return Err(SessionStoreError::Corrupt(format!(
            "session file `{}` is empty (missing header)",
            path.display()
        )));
    }

    let skip_plan = match mode {
        JournalReadMode::ActiveWindow => prescan_active_window(path, max_readable_bytes, cancel)?,
        JournalReadMode::FullHistory => None,
    };

    if let Some(plan) = skip_plan {
        match read_journal_stream(
            path,
            expected_session_id,
            max_file_bytes,
            false,
            salvage_tail,
            Some(&plan),
            cancel,
        )? {
            StreamParseOutcome::Parsed(parsed) => return Ok(Some((*parsed, fp))),
            StreamParseOutcome::InvalidSkipBoundary => {}
        }
    }

    match read_journal_stream(
        path,
        expected_session_id,
        max_file_bytes,
        false,
        salvage_tail,
        None,
        cancel,
    )? {
        StreamParseOutcome::Parsed(parsed) => Ok(Some((*parsed, fp))),
        StreamParseOutcome::InvalidSkipBoundary => unreachable!("skip_plan is None"),
    }
}

pub(super) fn check_newline(
    path: &Path,
    id: &str,
    max: usize,
    c: &CancelToken,
) -> SessionStoreResult<SessionRecord> {
    match read_journal_stream(path, id, max, true, false, None, c)? {
        StreamParseOutcome::Parsed(p) => Ok(p.record),
        StreamParseOutcome::InvalidSkipBoundary => {
            Err(SessionStoreError::Corrupt("invalid final append".into()))
        }
    }
}

fn read_journal_stream(
    path: &Path,
    expected_session_id: &str,
    max_file_bytes: usize,
    virtual_newline: bool,
    salvage_tail: bool,
    skip_plan: Option<&ActiveSkipPlan>,
    cancel: &CancelToken,
) -> SessionStoreResult<StreamParseOutcome> {
    let file = std::fs::File::open(path).map_err(|e| map_io_err("open session file", path, e))?;
    let max_readable_bytes = max_file_bytes.saturating_add(UPGRADE_HEADER_HEADROOM_BYTES);
    let suffix: &[u8] = if virtual_newline { b"\n" } else { b"" };
    let mut reader = BufReader::with_capacity(STREAM_LINE_BUF_SHRINK_CAP, file.chain(suffix));
    let mut line_buf: Vec<u8> = Vec::with_capacity(8 * 1024);

    let skip_until = skip_plan.map_or(0, |p| p.skip_until);

    let mut record = SessionRecord::default();
    let mut saw_header = false;
    let mut expected_next_ver = 1u64;
    let mut valid_prefix_bytes = 0usize;
    let mut had_salvaged_tail = false;
    let mut dropped_prefix_messages = 0usize;
    let mut in_memory_skipped_prefix = 0usize;
    let mut compaction_line_count = 0usize;
    let mut append_line_count = 0usize;

    let mut offset = 0usize;
    let mut line_no = 0usize;
    loop {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session parse cancelled".to_string(),
            ));
        }
        line_buf.clear();
        if line_buf.capacity() > STREAM_LINE_BUF_SHRINK_CAP {
            line_buf.shrink_to(STREAM_LINE_BUF_SHRINK_CAP);
        }
        let remaining_budget = max_readable_bytes.saturating_sub(offset);
        let line_total_bytes = reader
            .by_ref()
            .take((remaining_budget.saturating_add(1)) as u64)
            .read_until(b'\n', &mut line_buf)
            .map_err(|e| map_io_err("read session file", path, e))?;
        if line_total_bytes == 0 {
            if line_no == 0 {
                return Err(SessionStoreError::Corrupt(format!(
                    "session file `{}` is empty (missing header)",
                    path.display()
                )));
            }
            break;
        }
        line_no += 1;
        let next_offset = offset.saturating_add(line_total_bytes);
        if next_offset > max_readable_bytes {
            return Err(SessionStoreError::Corrupt(format!(
                "session file `{}` exceeds max_session_file_bytes ({max_file_bytes})",
                path.display(),
            )));
        }

        let has_newline = line_buf.ends_with(b"\n");
        let is_last_line = if !has_newline {
            true
        } else {
            reader
                .fill_buf()
                .map_err(|e| map_io_err("peek session EOF", path, e))?
                .is_empty()
        };
        let line_bytes = if has_newline {
            &line_buf[..line_total_bytes - 1]
        } else {
            &line_buf[..]
        };
        let trimmed_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);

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

        let line_start_idx = record.messages.len();
        let skip_entire_line = skip_plan.is_some_and(|plan| {
            saw_header
                && plan
                    .line_msg_ends
                    .get(line_no - 1)
                    .is_some_and(|&end| end <= plan.skip_until && end > line_start_idx)
        });

        if skip_entire_line {
            let parsed: SkippedJournalLine = match serde_json::from_str(trimmed) {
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
            match parsed.kind {
                PrescanKind::Header => {
                    return Err(SessionStoreError::Corrupt(format!(
                        "session file `{}` has duplicate header at line {line_no}",
                        path.display()
                    )));
                }
                PrescanKind::Snapshot => {
                    let dropped = parsed.dropped_prefix_messages;
                    if !saw_header || line_no != 2 {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` snapshot must appear immediately after header (found at line {line_no})",
                            path.display()
                        )));
                    }
                    if parsed.v != JSONL_SCHEMA_VERSION {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` line {line_no} has unsupported schema version {}",
                            path.display(),
                            parsed.v
                        )));
                    }
                    if parsed.version == 0 {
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
                    if !has_valid_dropped_prefix_compaction(dropped, parsed.compaction.as_ref()) {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` line {line_no} has dropped_prefix_messages ({dropped}) without a covering compaction checkpoint",
                            path.display()
                        )));
                    }
                    expected_next_ver = parsed.version.saturating_add(1);
                    record.version = parsed.version;
                    record.system_prompt = parsed.system_prompt;
                    if parsed.compaction.is_some() {
                        compaction_line_count = compaction_line_count.saturating_add(1);
                    }
                    record.compaction = parsed.compaction;
                    record.usage_checkpoint = parsed.usage_checkpoint;
                    record.recovery = parsed.recovery;
                    dropped_prefix_messages = dropped;
                    let total_slots = dropped.saturating_add(parsed.messages.0);
                    record.messages.reserve(total_slots);
                    for _ in 0..total_slots {
                        record.messages.push(Message::compacted_tombstone());
                    }
                    in_memory_skipped_prefix = in_memory_skipped_prefix.max(record.messages.len());
                }
                PrescanKind::Append => {
                    if parsed.v != JSONL_SCHEMA_VERSION {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` line {line_no} has unsupported schema version {}",
                            path.display(),
                            parsed.v
                        )));
                    }
                    if parsed.version != expected_next_ver {
                        return Err(SessionStoreError::Corrupt(format!(
                            "session file `{}` line {line_no} expected version {expected_next_ver}, found {}",
                            path.display(),
                            parsed.version
                        )));
                    }
                    expected_next_ver = expected_next_ver.saturating_add(1);
                    append_line_count = append_line_count.saturating_add(1);
                    record.version = parsed.version;
                    if let Some(prompt) = parsed.set_system_prompt {
                        record.system_prompt = prompt;
                    }
                    if let Some(compaction) = parsed.set_compaction {
                        compaction_line_count = compaction_line_count.saturating_add(1);
                        record.compaction = compaction;
                    }
                    if let Some(uc) = parsed.set_usage_checkpoint {
                        record.usage_checkpoint = uc;
                    }
                    if let Some(recovery) = parsed.set_recovery {
                        record.recovery = recovery;
                    }
                    record.messages.reserve(parsed.messages.0);
                    for _ in 0..parsed.messages.0 {
                        record.messages.push(Message::compacted_tombstone());
                    }
                    in_memory_skipped_prefix = in_memory_skipped_prefix.max(record.messages.len());
                }
            }

            offset += line_total_bytes;
            valid_prefix_bytes = offset;
            continue;
        }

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
                    record.messages.push(Message::compacted_tombstone());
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

        if skip_until > 0 && line_start_idx <= skip_until && record.messages.len() > skip_until {
            if matches!(
                record.messages.get(skip_until),
                Some(Message::ToolResult(_))
            ) {
                return Ok(StreamParseOutcome::InvalidSkipBoundary);
            }
            for slot in &mut record.messages[line_start_idx..skip_until] {
                if !slot.is_compacted_tombstone() {
                    *slot = Message::compacted_tombstone();
                }
            }
            in_memory_skipped_prefix = in_memory_skipped_prefix.max(skip_until);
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

    Ok(StreamParseOutcome::Parsed(Box::new(ParsedJournal {
        record,
        valid_prefix_bytes,
        had_salvaged_tail,
        dropped_prefix_messages,
        in_memory_skipped_prefix,
        compaction_line_count,
        append_line_count,
    })))
}
