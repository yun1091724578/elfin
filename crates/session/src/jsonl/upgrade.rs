//! One-time upgrade while holding the session's exclusive journal lock.
//! Replace only the header. Keep append lines (including any torn tail) byte-for-byte.
use super::codec::{map_io_err, FileFingerprint};
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use std::{fs, io::Write, path::Path};

pub(super) fn stamp(
    path: &Path,
    id: u64,
    max: usize,
    sync: bool,
    cancel: &CancelToken,
) -> SessionStoreResult<FileFingerprint> {
    let raw = fs::read(path).map_err(|e| map_io_err("read legacy journal", path, e))?;
    let end = raw.iter().position(|b| *b == b'\n').unwrap_or(raw.len());
    let mut header: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&raw[..end])
            .map_err(|e| SessionStoreError::Corrupt(format!("legacy session header: {e}")))?;
    header.insert("instance".into(), id.into());
    let encoded = serde_json::to_vec(&header)
        .map_err(|e| SessionStoreError::Corrupt(format!("session identity: {e}")))?;
    if encoded.len().saturating_add(raw.len() - end) > max {
        return Err(SessionStoreError::Io(
            "session identity upgrade exceeds max_session_file_bytes".into(),
        ));
    }
    let meta = fs::metadata(path).map_err(|e| map_io_err("stat legacy journal", path, e))?;
    let tmp = path.with_file_name(format!(".upgrade-{id:016x}"));
    let mut stage =
        fs::File::create_new(&tmp).map_err(|e| map_io_err("create upgrade stage", &tmp, e))?;
    let write = (|| -> std::io::Result<()> {
        stage.set_permissions(meta.permissions())?;
        stage.write_all(&encoded)?;
        stage.write_all(&raw[end..])?;
        stage.set_modified(meta.modified()?)?;
        if sync {
            stage.sync_all()?;
        }
        Ok(())
    })();
    drop(stage);
    if cancel.is_cancelled() {
        let _ = fs::remove_file(&tmp);
        return Err(SessionStoreError::Cancelled(
            "session identity upgrade cancelled".into(),
        ));
    }
    if let Err(e) = write.and_then(|_| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(map_io_err("upgrade legacy journal", path, e));
    }
    let meta = fs::metadata(path).map_err(|e| map_io_err("stat upgraded journal", path, e))?;
    Ok(FileFingerprint::from_meta(&meta))
}
