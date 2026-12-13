//! Shared private-permission (`0o600` on Unix), crash-safe atomic file creation and replacement
//! helpers for [`super::JsonlSessionStore`].

use super::codec::map_io_err;
use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Open a brand-new file exclusively (`create_new(true)`) with owner-only `0o600` permissions on
/// Unix so session journals, vacuum/upgrade staging files, and artifacts are never world-readable.
pub(crate) fn open_private_create_new(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Create a directory tree, applying owner-only `0o700` permissions on Unix when newly created.
pub(crate) fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Best-effort parent directory `sync_all()` on Unix after an atomic rename/link so directory
/// metadata is durable across power loss.
pub(crate) fn sync_parent_dir_best_effort(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Open a unique hidden sibling temp file under `dir` with `0o600` permissions on Unix.
pub(crate) fn create_private_temp_file(
    dir: &Path,
    prefix: &str,
    label: &str,
) -> SessionStoreResult<(PathBuf, File)> {
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!("{prefix}.{pid}.{seq}"));
        match open_private_create_new(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(map_io_err("create temp file", &candidate, e)),
        }
    }
    Err(SessionStoreError::Io(format!(
        "exhausted temp file retries for `{label}`"
    )))
}

/// Atomically rename `src` over `dst`, retrying transient Windows AV/indexer filter
/// `ERROR_ACCESS_DENIED` / `ERROR_SHARING_VIOLATION` collisions for up to ~2s while honoring
/// cooperative cancellation.
pub(crate) fn atomic_rename(
    src: &Path,
    dst: &Path,
    cancel: Option<&CancelToken>,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::time::{Duration, Instant};
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const MAX_RETRY_WINDOW: Duration = Duration::from_secs(2);

        let start = Instant::now();
        let mut delay_ms = 5u64;
        loop {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                    ) && start.elapsed() < MAX_RETRY_WINDOW =>
                {
                    if cancel.is_some_and(CancelToken::is_cancelled) {
                        return Err(std::io::Error::new(
                            ErrorKind::Interrupted,
                            "atomic rename cancelled",
                        ));
                    }
                    let remaining = MAX_RETRY_WINDOW.saturating_sub(start.elapsed());
                    std::thread::sleep(Duration::from_millis(delay_ms).min(remaining));
                    delay_ms = (delay_ms.saturating_mul(2)).min(50);
                }
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(windows))]
    {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "atomic rename cancelled",
            ));
        }
        fs::rename(src, dst)
    }
}

/// Write `bytes` to a sibling private (`0o600`) temp file, optionally preserve `modified`,
/// `sync_all()` when `fsync` is enabled, and atomically rename over `target`.
pub(crate) fn write_atomic_replace(
    target: &Path,
    bytes: &[u8],
    preserve_modified: Option<SystemTime>,
    fsync: bool,
    cancel: &CancelToken,
    tmp_prefix: &str,
    op_label: &str,
) -> SessionStoreResult<()> {
    if cancel.is_cancelled() {
        return Err(SessionStoreError::Cancelled(format!(
            "{op_label} cancelled"
        )));
    }
    let parent = target.parent().ok_or_else(|| {
        SessionStoreError::Io(format!(
            "{op_label} target `{}` has no parent directory",
            target.display()
        ))
    })?;
    let (tmp_path, mut stage) = create_private_temp_file(parent, tmp_prefix, op_label)?;
    let write_res = (|| -> std::io::Result<()> {
        stage.write_all(bytes)?;
        if let Some(modified) = preserve_modified {
            stage.set_modified(modified)?;
        }
        if fsync {
            stage.sync_all()?;
        }
        Ok(())
    })();
    drop(stage);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(map_io_err(
            &format!("{op_label} (stage write)"),
            &tmp_path,
            e,
        ));
    }
    if cancel.is_cancelled() {
        let _ = fs::remove_file(&tmp_path);
        return Err(SessionStoreError::Cancelled(format!(
            "{op_label} cancelled"
        )));
    }
    if let Err(e) = atomic_rename(&tmp_path, target, Some(cancel)) {
        let _ = fs::remove_file(&tmp_path);
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(format!(
                "{op_label} cancelled"
            )));
        }
        return Err(map_io_err(
            &format!("{op_label} (atomic rename)"),
            target,
            e,
        ));
    }
    if fsync {
        sync_parent_dir_best_effort(target);
    }
    Ok(())
}

/// Write `bytes` to a private (`0o600`) sibling temp file and publish exclusively at `target` via
/// `hard_link` (falling back to `create_new` on filesystems that disallow hard links), ensuring a
/// crash mid-create never leaves 0-byte debris and an existing target is never overwritten.
pub(crate) fn create_exclusive_file(
    data_dir: &Path,
    stem: &str,
    session_id: &str,
    target: &Path,
    bytes: &[u8],
    fsync: bool,
) -> SessionStoreResult<()> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(SessionStoreError::Busy(format!(
            "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
        )));
    }
    let (tmp_path, mut file) =
        create_private_temp_file(data_dir, &format!(".tmp.{stem}"), session_id)?;
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(map_io_err("write initial session file", &tmp_path, e));
    }
    if fsync {
        if let Err(e) = file.sync_data() {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(map_io_err("fsync initial session file", &tmp_path, e));
        }
    }
    drop(file);
    match fs::hard_link(&tmp_path, target) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            if fsync {
                sync_parent_dir_best_effort(target);
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Err(SessionStoreError::Busy(format!(
                "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
            )))
        }
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::Unsupported | ErrorKind::PermissionDenied
            ) =>
        {
            let _ = fs::remove_file(&tmp_path);
            let mut direct = open_private_create_new(target).map_err(|err| {
                if err.kind() == ErrorKind::AlreadyExists {
                    SessionStoreError::Busy(format!(
                        "optimistic concurrency conflict creating session `{session_id}`: file created concurrently"
                    ))
                } else {
                    map_io_err("commit initial session file", target, err)
                }
            })?;
            if let Err(io_err) = direct.write_all(bytes) {
                drop(direct);
                let _ = fs::remove_file(target);
                return Err(map_io_err("commit initial session file", target, io_err));
            }
            if fsync {
                if let Err(io_err) = direct.sync_data() {
                    drop(direct);
                    let _ = fs::remove_file(target);
                    return Err(map_io_err("fsync initial session file", target, io_err));
                }
            }
            drop(direct);
            if fsync {
                sync_parent_dir_best_effort(target);
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(map_io_err("commit initial session file", target, e))
        }
    }
}
