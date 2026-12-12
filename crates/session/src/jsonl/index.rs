//! Journal directory indexing. List ordering and last saved session are separate facts.
use super::codec::{encode_session_filename, map_io_err, read_header_session_id};
use crate::error::{SessionStoreError, SessionStoreResult};
use crate::lock::acquire_exclusive_lock;
use corin::core::CancelToken;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
pub(crate) fn scan_session_entries(
    data_dir: &Path,
    cancel: &CancelToken,
) -> SessionStoreResult<Vec<(String, PathBuf, SystemTime, u64)>> {
    if cancel.is_cancelled() {
        return Err(SessionStoreError::Cancelled(
            "session directory scan cancelled".to_string(),
        ));
    }
    let read_dir = std::fs::read_dir(data_dir)
        .map_err(|e| map_io_err("read session data_dir", data_dir, e))?;
    let mut out = Vec::new();
    for entry in read_dir {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session directory scan cancelled".to_string(),
            ));
        }
        let entry = entry.map_err(|e| map_io_err("iterate session data_dir", data_dir, e))?;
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
        let lock_path = data_dir.join(format!("{stem}.lock"));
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

pub(crate) fn list(
    data_dir: &Path,
    cancel: &CancelToken,
) -> SessionStoreResult<elfin_ir::SessionListResponse> {
    let entries = scan_session_entries(data_dir, cancel)?;
    let latest = entries
        .iter()
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)))
        .map(|entry| entry.0.clone());
    let mut session_ids: Vec<_> = entries.into_iter().map(|e| e.0).collect();
    session_ids.sort();
    Ok(elfin_ir::SessionListResponse {
        session_ids,
        latest,
    })
}
