//! Per-session content-addressed Artifact Store (`<data_dir>/artifacts/<session_stem>/art_<hex>.txt`).
//!
//! Enables recoverable `microCompact` and bounded output externalization across Tier-1 plugins
//! (`context@1` writes via `session@1::put_artifact`, `tools@1` reads via `session@1::read_artifact`)
//! without introducing any Tier-1 horizontal Cargo coupling.

use super::codec::{encode_session_stem, map_io_err, validate_session_id};
use crate::error::{SessionStoreError, SessionStoreResult};
pub use elfin_ir::{compute_artifact_id, MAX_ARTIFACT_BYTES};
use elfin_ir::{SessionPutArtifactResponse, SessionReadArtifactResponse};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Default read window for `session@1::read_artifact` when `max_bytes` is omitted (24 KiB).
pub const DEFAULT_READ_ARTIFACT_BYTES: usize = 24 * 1024;
/// Hard ceiling on a single `session@1::read_artifact` response page (256 KiB).
pub const MAX_READ_ARTIFACT_BYTES: usize = 256 * 1024;

static ARTIFACT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn validate_artifact_id(artifact_id: &str) -> SessionStoreResult<()> {
    let valid = artifact_id.starts_with("art_")
        && artifact_id.len() == 20
        && artifact_id[4..].bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(SessionStoreError::BadRequest(format!(
            "invalid artifact_id `{artifact_id}` (expected `art_<16hex>`)"
        )));
    }
    Ok(())
}

fn artifact_path(data_dir: &Path, session_id: &str, artifact_id: &str) -> PathBuf {
    data_dir
        .join("artifacts")
        .join(encode_session_stem(session_id))
        .join(format!("{artifact_id}.txt"))
}

/// Store an immutable UTF-8 artifact for `session_id` (deduplicated by content hash).
pub(crate) fn put_session_artifact(
    data_dir: &Path,
    session_id: &str,
    tool_name: &str,
    content: &str,
) -> SessionStoreResult<SessionPutArtifactResponse> {
    validate_session_id(session_id)?;
    let bytes = content.len();
    if bytes > MAX_ARTIFACT_BYTES {
        return Err(SessionStoreError::BadRequest(format!(
            "artifact size ({bytes} bytes) exceeds maximum allowed ({MAX_ARTIFACT_BYTES} bytes)"
        )));
    }
    let artifact_id = compute_artifact_id(tool_name, content);
    let target = artifact_path(data_dir, session_id, &artifact_id);
    if target.exists() {
        return Ok(SessionPutArtifactResponse { artifact_id, bytes });
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| map_io_err("create artifact dir", parent, e))?;
    }
    let pid = std::process::id();
    let seq = ARTIFACT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = target.with_extension(format!("tmp.{pid}.{seq}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(map_io_err("write artifact temp", &tmp, e));
    }
    match fs::rename(&tmp, &target) {
        Ok(()) => {}
        Err(_) if target.exists() => {
            let _ = fs::remove_file(&tmp);
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(map_io_err("commit artifact", &target, e));
        }
    }
    Ok(SessionPutArtifactResponse { artifact_id, bytes })
}

/// Read a UTF-8 bounded slice of a stored session artifact starting at `offset_bytes`.
pub(crate) fn read_session_artifact(
    data_dir: &Path,
    session_id: &str,
    artifact_id: &str,
    offset_bytes: usize,
    max_bytes: Option<usize>,
) -> SessionStoreResult<SessionReadArtifactResponse> {
    validate_session_id(session_id)?;
    validate_artifact_id(artifact_id)?;
    let target = artifact_path(data_dir, session_id, artifact_id);
    let mut file = match File::open(&target) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(SessionReadArtifactResponse {
                found: false,
                content: String::new(),
                total_bytes: 0,
                truncated: false,
            });
        }
        Err(e) => return Err(map_io_err("open artifact", &target, e)),
    };
    let total_bytes = file
        .metadata()
        .map_err(|e| map_io_err("stat artifact", &target, e))?
        .len() as usize;
    if offset_bytes >= total_bytes {
        return Ok(SessionReadArtifactResponse {
            found: true,
            content: String::new(),
            total_bytes,
            truncated: false,
        });
    }
    // Clamp minimum page window to 4 bytes (max UTF-8 scalar width) so non-EOF reads always
    // advance by at least 1 complete UTF-8 character and never stall pagination loops.
    let limit = max_bytes
        .unwrap_or(DEFAULT_READ_ARTIFACT_BYTES)
        .clamp(4, MAX_READ_ARTIFACT_BYTES);
    file.seek(SeekFrom::Start(offset_bytes as u64))
        .map_err(|e| map_io_err("seek artifact", &target, e))?;
    let mut raw = Vec::with_capacity(limit.min(total_bytes - offset_bytes));
    file.take(limit as u64)
        .read_to_end(&mut raw)
        .map_err(|e| map_io_err("read artifact", &target, e))?;
    if offset_bytes > 0 && raw.first().is_some_and(|b| (b & 0xC0) == 0x80) {
        return Err(SessionStoreError::BadRequest(format!(
            "offset_bytes ({offset_bytes}) does not fall on a UTF-8 character boundary"
        )));
    }
    // Trim any incomplete trailing multi-byte UTF-8 sequence when more bytes follow on disk so
    // paginated reads never emit spurious U+FFFD replacement characters at page boundaries.
    let raw_truncated = offset_bytes.saturating_add(raw.len()) < total_bytes;
    let valid_slice = match std::str::from_utf8(&raw) {
        Ok(s) => s.as_bytes(),
        Err(err) if raw_truncated && err.error_len().is_none() => &raw[..err.valid_up_to()],
        Err(_) => &raw[..],
    };
    let truncated = offset_bytes.saturating_add(valid_slice.len()) < total_bytes;
    let content = String::from_utf8_lossy(valid_slice).into_owned();
    Ok(SessionReadArtifactResponse {
        found: true,
        content,
        total_bytes,
        truncated,
    })
}

/// Copy all persisted artifact files from `source_session_id` to `target_session_id` (used when
/// forking a session so archived tool-result pointers remain readable under the forked ID).
pub(crate) fn copy_session_artifacts(
    data_dir: &Path,
    source_session_id: &str,
    target_session_id: &str,
) -> SessionStoreResult<()> {
    let src_dir = data_dir
        .join("artifacts")
        .join(encode_session_stem(source_session_id));
    let entries = match fs::read_dir(&src_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(map_io_err("read source artifact dir", &src_dir, e)),
    };
    let dst_dir = data_dir
        .join("artifacts")
        .join(encode_session_stem(target_session_id));
    let mut created_dst = false;
    for entry in entries {
        let entry = entry.map_err(|e| map_io_err("iterate source artifact dir", &src_dir, e))?;
        let file_type = entry
            .file_type()
            .map_err(|e| map_io_err("stat source artifact entry", &entry.path(), e))?;
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".txt") {
            continue;
        }
        if !created_dst {
            fs::create_dir_all(&dst_dir)
                .map_err(|e| map_io_err("create target artifact dir", &dst_dir, e))?;
            created_dst = true;
        }
        let dst_path = dst_dir.join(name_str);
        if dst_path.exists() {
            continue;
        }
        fs::copy(entry.path(), &dst_path)
            .map_err(|e| map_io_err("copy session artifact", &dst_path, e))?;
    }
    Ok(())
}

/// Best-effort cleanup of a session's artifacts directory (invoked on `delete` / `reset`).
pub(crate) fn remove_session_artifacts(data_dir: &Path, session_id: &str) {
    let dir = data_dir
        .join("artifacts")
        .join(encode_session_stem(session_id));
    let _ = fs::remove_dir_all(&dir);
}
