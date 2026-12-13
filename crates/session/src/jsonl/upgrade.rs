//! One-time upgrade while holding the session's exclusive journal lock.
//! Replace only the header. Keep append lines (including any torn tail) byte-for-byte.

use super::codec::{map_io_err, FileFingerprint};
use super::fs_util::{atomic_rename, open_private_create_new, sync_parent_dir_best_effort};
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use std::{fs, io::Write, path::Path};

/// Extra headroom granted above `max_session_file_bytes` when stamping `"instance"` onto a legacy
/// session header during read-only `load()` so legacy sessions near the cap are never bricked.
pub(crate) const UPGRADE_HEADER_HEADROOM_BYTES: usize = 4 * 1024;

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
    if encoded.len().saturating_add(raw.len() - end) > max_with_headroom {
        return Err(SessionStoreError::Io(
            "session identity upgrade exceeds max_session_file_bytes".into(),
        ));
    }
    let tmp = path.with_file_name(format!(".upgrade-{id:016x}"));
    let mut stage =
        open_private_create_new(&tmp).map_err(|e| map_io_err("create upgrade stage", &tmp, e))?;
    let write = (|| -> std::io::Result<()> {
        stage.write_all(&encoded)?;
        stage.write_all(&raw[end..])?;
        if let Ok(modified) = meta.modified() {
            stage.set_modified(modified)?;
        }
        if sync {
            stage.sync_all()?;
        }
        Ok(())
    })();
    drop(stage);
    if let Err(e) = write {
        let _ = fs::remove_file(&tmp);
        return Err(map_io_err("upgrade legacy journal (stage write)", &tmp, e));
    }
    if cancel.is_cancelled() {
        let _ = fs::remove_file(&tmp);
        return Err(SessionStoreError::Cancelled(
            "session identity upgrade cancelled".into(),
        ));
    }
    if let Err(e) = atomic_rename(&tmp, path, Some(cancel)) {
        let _ = fs::remove_file(&tmp);
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session identity upgrade cancelled".into(),
            ));
        }
        return Err(map_io_err(
            "upgrade legacy journal (atomic rename)",
            path,
            e,
        ));
    }
    if sync {
        sync_parent_dir_best_effort(path);
    }
    let meta = fs::metadata(path).map_err(|e| map_io_err("stat upgraded journal", path, e))?;
    Ok(FileFingerprint::from_meta(&meta))
}
