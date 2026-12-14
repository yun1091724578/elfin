//! One-time upgrade while holding the session's exclusive journal lock.
//! Replace only the header. Keep append lines (including any torn tail) byte-for-byte.

use super::codec::{map_io_err, FileFingerprint, UPGRADE_HEADER_HEADROOM_BYTES};
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_fs::{atomic_write_with_cancel, AtomicWriteOptions};
use std::io::ErrorKind;
use std::{fs, path::Path};

pub(super) fn stamp(
    path: &Path,
    id: u64,
    max: usize,
    sync: bool,
    cancel: &CancelToken,
) -> SessionStoreResult<FileFingerprint> {
    if cancel.is_cancelled() {
        return Err(SessionStoreError::Cancelled(
            "session identity upgrade cancelled".into(),
        ));
    }
    let meta = fs::metadata(path).map_err(|e| map_io_err("stat legacy journal", path, e))?;
    let max_with_headroom = max.saturating_add(UPGRADE_HEADER_HEADROOM_BYTES);
    if meta.len() > max_with_headroom as u64 {
        return Err(SessionStoreError::Io(
            "legacy session exceeds max_session_file_bytes".into(),
        ));
    }
    let raw = fs::read(path).map_err(|e| map_io_err("read legacy journal", path, e))?;
    let end = raw.iter().position(|b| *b == b'\n').unwrap_or(raw.len());
    let mut header: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&raw[..end])
            .map_err(|e| SessionStoreError::Corrupt(format!("legacy session header: {e}")))?;
    header.insert("instance".into(), id.into());
    let encoded = serde_json::to_vec(&header)
        .map_err(|e| SessionStoreError::Corrupt(format!("session identity: {e}")))?;
    let upgraded_len = encoded.len().saturating_add(raw.len() - end);
    if upgraded_len > max_with_headroom {
        return Err(SessionStoreError::Io(
            "session identity upgrade exceeds max_session_file_bytes".into(),
        ));
    }

    let mut upgraded = Vec::with_capacity(upgraded_len);
    upgraded.extend_from_slice(&encoded);
    upgraded.extend_from_slice(&raw[end..]);

    let opts = AtomicWriteOptions {
        fsync: sync,
        preserve_mtime: meta.modified().ok(),
    };
    if let Err(e) = atomic_write_with_cancel(path, &upgraded, opts, || cancel.is_cancelled()) {
        if e.kind() == ErrorKind::Interrupted || cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session identity upgrade cancelled".into(),
            ));
        }
        return Err(map_io_err("upgrade legacy journal", path, e));
    }

    let meta = fs::metadata(path).map_err(|e| map_io_err("stat upgraded journal", path, e))?;
    Ok(FileFingerprint::from_meta(&meta))
}
