//! Wire codec, SHA-256 safe filename encoding, header parsing, and file fingerprinting for
//! [`super::JsonlSessionStore`].

use crate::error::{SessionStoreError, SessionStoreResult};
use elfin_ir::{
    CompactionCheckpoint, Message, SessionAppend, SessionRecord, SessionRecoveryState,
    UsageCheckpoint,
};
use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::path::Path;
use std::time::SystemTime;

pub const JSONL_SCHEMA_VERSION: u16 = 1;
/// Extra headroom granted above `max_session_file_bytes` when stamping `"instance"` onto a legacy
/// session header during read-only `load()` so legacy sessions near the cap are never bricked.
pub(crate) const UPGRADE_HEADER_HEADROOM_BYTES: usize = 4 * 1024;
const MAX_SESSION_ID_BYTES: usize = 256;
const MAX_SLUG_BYTES: usize = 48;
const MAX_HEADER_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileFingerprint {
    pub(crate) len: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) created: Option<SystemTime>,
    #[cfg(unix)]
    pub(crate) ino: u64,
}

impl FileFingerprint {
    pub(crate) fn from_meta(meta: &Metadata) -> Self {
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

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum JournalLine {
    Header {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance: Option<u64>,
        v: u16,
        session_id: String,
    },
    /// Vacuumed generational snapshot replacing superseded pre-compaction history and redundant
    /// checkpoint lines while preserving monotonic `version` and authoritative message indices.
    Snapshot {
        v: u16,
        version: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        system_prompt: Option<String>,
        #[serde(default, skip_serializing_if = "is_zero_usize")]
        dropped_prefix_messages: usize,
        #[serde(default)]
        messages: Vec<Message>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compaction: Option<CompactionCheckpoint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage_checkpoint: Option<UsageCheckpoint>,
        #[serde(default, skip_serializing_if = "SessionRecoveryState::is_empty")]
        recovery: SessionRecoveryState,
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
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_explicit_option"
        )]
        set_usage_checkpoint: Option<Option<UsageCheckpoint>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        set_recovery: Option<SessionRecoveryState>,
    },
}

/// Zero-copy borrowed two-slice message sequence serialized as one contiguous JSON array,
/// eliminating full-tail `Vec<Message>` clones during journal vacuum.
pub(crate) struct ChainedMessages<'a>(pub(crate) &'a [Message], pub(crate) &'a [Message]);

impl Serialize for ChainedMessages<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().chain(self.1.iter()))
    }
}

/// Borrowed wire-identical serializer matching [`JournalLine`] without cloning message buffers.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum JournalLineRef<'a> {
    Header {
        #[serde(skip_serializing_if = "Option::is_none")]
        instance: Option<u64>,
        v: u16,
        session_id: &'a str,
    },
    Snapshot {
        v: u16,
        version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        system_prompt: Option<&'a str>,
        #[serde(skip_serializing_if = "is_zero_usize")]
        dropped_prefix_messages: usize,
        messages: ChainedMessages<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        compaction: Option<&'a CompactionCheckpoint>,
        #[serde(skip_serializing_if = "Option::is_none")]
        usage_checkpoint: Option<&'a UsageCheckpoint>,
        #[serde(skip_serializing_if = "Option::is_none")]
        recovery: Option<&'a SessionRecoveryState>,
    },
    Append {
        v: u16,
        version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        set_system_prompt: Option<&'a Option<String>>,
        messages: &'a [Message],
        #[serde(skip_serializing_if = "Option::is_none")]
        set_compaction: Option<&'a Option<CompactionCheckpoint>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        set_usage_checkpoint: Option<&'a Option<UsageCheckpoint>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        set_recovery: Option<&'a SessionRecoveryState>,
    },
}

pub(super) fn deserialize_explicit_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

pub(crate) fn read_header_session_id(path: &Path) -> SessionStoreResult<Option<String>> {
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
            ..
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

pub(crate) fn map_io_err(op: &str, path: &Path, err: std::io::Error) -> SessionStoreError {
    SessionStoreError::Io(format!("{op} `{}` failed: {err}", path.display()))
}

/// Core vacuumed-snapshot invariant: whenever `dropped_prefix_messages > 0`, a compaction
/// checkpoint MUST be present with `covered_until >= dropped_prefix_messages`, otherwise the
/// synthetic tombstone prefix has no summary covering it.
pub(crate) fn has_valid_dropped_prefix_compaction(
    dropped_prefix_messages: usize,
    compaction: Option<&CompactionCheckpoint>,
) -> bool {
    dropped_prefix_messages == 0
        || compaction.is_some_and(|cp| cp.covered_until >= dropped_prefix_messages)
}

/// Returns the valid `covered_until` prefix length of `record` matching `context@1` semantics.
pub(crate) fn valid_covered_until(record: &SessionRecord) -> usize {
    record
        .compaction
        .as_ref()
        .filter(|cp| {
            cp.covered_until > 0
                && cp.covered_until <= record.messages.len()
                && !matches!(
                    record.messages.get(cp.covered_until),
                    Some(Message::ToolResult(_))
                )
        })
        .map_or(0, |cp| cp.covered_until)
}

/// Returns the valid `covered_until` prefix length after applying `delta` on top of `record`.
pub(crate) fn valid_covered_until_with_delta(
    record: &SessionRecord,
    delta: &SessionAppend,
) -> usize {
    let effective_compaction = match &delta.set_compaction {
        Some(opt) => opt.as_ref(),
        None => record.compaction.as_ref(),
    };
    let combined_len = record.messages.len().saturating_add(delta.messages.len());
    let msg_at = |idx: usize| -> Option<&Message> {
        if idx < record.messages.len() {
            record.messages.get(idx)
        } else {
            delta.messages.get(idx - record.messages.len())
        }
    };
    effective_compaction
        .filter(|cp| {
            cp.covered_until > 0
                && cp.covered_until <= combined_len
                && !matches!(msg_at(cp.covered_until), Some(Message::ToolResult(_)))
        })
        .map_or(0, |cp| cp.covered_until)
}

/// Fast-path validation of `cp.covered_until` when updating `SessionMetaCache` without reading
/// the full journal from disk.
pub(crate) fn validate_cached_covered_until(
    cp: &CompactionCheckpoint,
    prev_message_count: usize,
    delta_messages: &[Message],
) -> usize {
    let combined_len = prev_message_count.saturating_add(delta_messages.len());
    if cp.covered_until == 0 || cp.covered_until > combined_len {
        return 0;
    }
    if cp.covered_until >= prev_message_count
        && matches!(
            delta_messages.get(cp.covered_until - prev_message_count),
            Some(Message::ToolResult(_))
        )
    {
        return 0;
    }
    cp.covered_until
}

/// Crash-atomic exclusive session journal creation backed by [`elfin_fs::create_exclusive_file_atomic`].
pub(crate) fn create_exclusive_session_file(
    session_id: &str,
    target: &Path,
    bytes: &[u8],
    fsync: bool,
) -> SessionStoreResult<()> {
    elfin_fs::create_exclusive_file_atomic(target, bytes, fsync).map_err(|err| {
        if err.kind() == ErrorKind::AlreadyExists {
            SessionStoreError::Busy(format!(
                "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
            ))
        } else {
            map_io_err("commit initial session file", target, err)
        }
    })
}

pub(crate) fn encode_session_lock_filename(session_id: &str) -> String {
    format!("{}.lock", encode_session_stem(session_id))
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

pub(crate) fn encode_session_stem(session_id: &str) -> String {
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

/// Minimal, zero-dependency FIPS 180-4 SHA-256 implementation for collision-resistant filenames
/// and content-addressed artifact IDs.
const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(h: &mut [u32; 8], chunk: &[u8; 64]) {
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
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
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

fn finish(mut h: [u32; 8], tail: &[u8], len: u64) -> [u8; 32] {
    let bit_len = len.wrapping_mul(8);
    let mut msg = Vec::with_capacity((tail.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(tail);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        compress(&mut h, chunk);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = INITIAL_STATE;
    let (blocks, tail) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    finish(state, tail, data.len() as u64)
}

/// Hash exactly the observed file length with a bounded buffer. A concurrent
/// short read or unexpected extra byte invalidates the repair proof.
pub(super) fn file_digest(
    path: &Path,
    len: u64,
    c: &corin::core::CancelToken,
) -> SessionStoreResult<[u8; 32]> {
    use std::io::Read;
    let mut file = File::open(path).map_err(|e| map_io_err("open digest", path, e))?;
    let mut buf = [0u8; 16384];
    let mut left = len;
    let mut state = INITIAL_STATE;
    let mut tail = Vec::new();
    while left > 0 {
        if c.is_cancelled() {
            return Err(SessionStoreError::Cancelled("digest cancelled".into()));
        }
        let n = left.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])
            .map_err(|e| map_io_err("hash session", path, e))?;
        let (blocks, rest) = buf[..n].as_chunks::<64>();
        for block in blocks {
            compress(&mut state, block);
        }
        left -= n as u64;
        if left == 0 {
            tail.extend_from_slice(rest);
            break;
        }
    }
    if file
        .read(&mut [0])
        .map_err(|e| map_io_err("check EOF", path, e))?
        != 0
    {
        return Err(SessionStoreError::Busy("journal changed".into()));
    }
    Ok(finish(state, &tail, len))
}
// A replacement can preserve both length and timestamps. Check the generation
// under the session lock before trusting a cache hit. Fall back to the full
// reader for oversized, missing or malformed headers.
pub(super) fn matches_instance(path: &Path, id: &str, expected: Option<u64>) -> bool {
    use std::io::{BufRead, BufReader, Read};
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut line = String::new();
    if BufReader::new(file.take(4096))
        .read_line(&mut line)
        .is_err()
        || !line.ends_with('\n')
    {
        return false;
    }
    matches!(serde_json::from_str::<JournalLine>(&line),
        Ok(JournalLine::Header { instance, session_id, v })
            if session_id == id && instance == expected && v == JSONL_SCHEMA_VERSION)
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
}
