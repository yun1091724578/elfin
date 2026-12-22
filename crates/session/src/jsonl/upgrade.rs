//! One-time streaming upgrade while holding the session's exclusive journal lock.
//! Replace only the header. Stream append lines (including any torn tail) byte-for-byte with O(1)
//! memory overhead via [`elfin_fs::atomic_write_stream_with_cancel`].

use super::codec::{map_io_err, FileFingerprint, UPGRADE_HEADER_HEADROOM_BYTES};
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_fs::{atomic_write_stream_with_cancel, AtomicStreamOutcome, AtomicWriteOptions};
use std::io::{self, BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::{fs, path::Path};

const UPGRADE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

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

    let file = fs::File::open(path).map_err(|e| map_io_err("open legacy journal", path, e))?;
    let mut reader = BufReader::with_capacity(UPGRADE_STREAM_CHUNK_BYTES, file);
    let mut first_line = Vec::new();
    let first_len = reader
        .read_until(b'\n', &mut first_line)
        .map_err(|e| map_io_err("read legacy journal header", path, e))?;
    let (header_bytes, trailer): (&[u8], &[u8]) = if first_line.ends_with(b"\n") {
        (&first_line[..first_len - 1], b"\n")
    } else {
        (&first_line[..], b"")
    };
    let mut header: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(header_bytes)
            .map_err(|e| SessionStoreError::Corrupt(format!("legacy session header: {e}")))?;
    header.insert("instance".into(), id.into());
    let encoded = serde_json::to_vec(&header)
        .map_err(|e| SessionStoreError::Corrupt(format!("session identity: {e}")))?;
    let body_remaining = (meta.len() as usize).saturating_sub(first_len);
    let expected_upgraded_len = encoded
        .len()
        .saturating_add(trailer.len())
        .saturating_add(body_remaining);
    if expected_upgraded_len > max_with_headroom {
        return Err(SessionStoreError::Io(
            "session identity upgrade exceeds max_session_file_bytes".into(),
        ));
    }

    let opts = AtomicWriteOptions {
        fsync: sync,
        preserve_mtime: meta.modified().ok(),
    };
    let exceeded_limit = std::cell::Cell::new(false);
    let exceeded_limit_ref = &exceeded_limit;
    let stream_res = atomic_write_stream_with_cancel(
        path,
        opts,
        || cancel.is_cancelled(),
        move |stage| {
            let mut writer = BufWriter::with_capacity(UPGRADE_STREAM_CHUNK_BYTES, stage);
            writer.write_all(&encoded)?;
            writer.write_all(trailer)?;
            let mut total_written = encoded.len().saturating_add(trailer.len());
            let mut buf = [0u8; UPGRADE_STREAM_CHUNK_BYTES];
            loop {
                if cancel.is_cancelled() {
                    drop(reader);
                    return Err(io::Error::new(
                        ErrorKind::Interrupted,
                        "session identity upgrade cancelled",
                    ));
                }
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total_written = total_written.saturating_add(n);
                if total_written > max_with_headroom {
                    exceeded_limit_ref.set(true);
                    drop(reader);
                    return Ok(AtomicStreamOutcome::Skip);
                }
                writer.write_all(&buf[..n])?;
            }
            writer.flush()?;
            // Close source handle BEFORE `atomic_rename` so Windows never hits sharing violation.
            drop(reader);
            Ok(AtomicStreamOutcome::Commit)
        },
    );
    if exceeded_limit.get() {
        return Err(SessionStoreError::Io(
            "session identity upgrade exceeds max_session_file_bytes".into(),
        ));
    }
    if let Err(e) = stream_res {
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
