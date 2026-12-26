//! Crash-safe atomic file writes, exclusive atomic creation, and Windows-resilient atomic renames.

use crate::private::{create_private_dir_all, create_private_temp_file, open_private_create_new};
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Retry policy for transient Windows AV / indexer filter sharing collisions during atomic rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenameRetryPolicy {
    /// Maximum total wall-clock duration to retry transient Windows errors.
    pub max_duration: Duration,
    /// Initial backoff delay before the first retry.
    pub initial_backoff: Duration,
    /// Upper bound on exponential backoff sleep between retries.
    pub max_backoff: Duration,
}

impl Default for RenameRetryPolicy {
    fn default() -> Self {
        Self {
            max_duration: Duration::from_secs(2),
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(50),
        }
    }
}

impl RenameRetryPolicy {
    /// Policy that performs a single rename attempt with no retries.
    pub const fn no_retry() -> Self {
        Self {
            max_duration: Duration::ZERO,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
        }
    }
}

/// Options controlling [`atomic_write_bytes`] and [`atomic_write_with_cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicWriteOptions {
    /// When `true`, flush staged file data/metadata via `sync_all` and best-effort sync the
    /// parent directory on Unix after rename.
    pub fsync: bool,
    /// Optional modification timestamp to apply to the staged file before atomic rename.
    pub preserve_mtime: Option<SystemTime>,
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            fsync: true,
            preserve_mtime: None,
        }
    }
}

impl AtomicWriteOptions {
    /// Durable atomic write (`fsync: true`, no preserved mtime).
    pub const fn durable() -> Self {
        Self {
            fsync: true,
            preserve_mtime: None,
        }
    }

    /// Non-fsynced atomic write (`fsync: false`, no preserved mtime).
    pub const fn fast() -> Self {
        Self {
            fsync: false,
            preserve_mtime: None,
        }
    }
}

/// Atomically rename `from` over `to`, retrying transient Windows `ERROR_ACCESS_DENIED` /
/// `ERROR_SHARING_VIOLATION` collisions with the default [`RenameRetryPolicy`] (up to 2s).
pub fn atomic_rename(from: &Path, to: &Path) -> io::Result<()> {
    atomic_rename_with_policy(from, to, RenameRetryPolicy::default(), || false)
}

/// Atomically rename `from` over `to` with the default [`RenameRetryPolicy`], aborting with
/// [`ErrorKind::Interrupted`] if `is_cancelled` returns `true`.
pub fn atomic_rename_with_cancel(
    from: &Path,
    to: &Path,
    is_cancelled: impl FnMut() -> bool,
) -> io::Result<()> {
    atomic_rename_with_policy(from, to, RenameRetryPolicy::default(), is_cancelled)
}

/// Atomically rename `from` over `to` using an explicit [`RenameRetryPolicy`] and cooperative
/// cancellation callback.
pub fn atomic_rename_with_policy(
    from: &Path,
    to: &Path,
    policy: RenameRetryPolicy,
    mut is_cancelled: impl FnMut() -> bool,
) -> io::Result<()> {
    if is_cancelled() {
        return Err(io::Error::new(
            ErrorKind::Interrupted,
            "atomic rename cancelled",
        ));
    }

    #[cfg(windows)]
    {
        use std::time::Instant;

        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;

        let start = Instant::now();
        let mut delay = policy.initial_backoff.max(Duration::from_millis(1));
        let max_backoff = policy.max_backoff.max(delay);

        loop {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let is_transient = match err.raw_os_error() {
                        Some(ERROR_SHARING_VIOLATION) => true,
                        // Replacing an existing directory fails permanently with ERROR_ACCESS_DENIED;
                        // fail fast instead of burning the retry budget.
                        Some(ERROR_ACCESS_DENIED) => {
                            !fs::symlink_metadata(to).is_ok_and(|m| m.is_dir())
                        }
                        _ => false,
                    };
                    if !is_transient || start.elapsed() >= policy.max_duration {
                        return Err(err);
                    }
                    if is_cancelled() {
                        return Err(io::Error::new(
                            ErrorKind::Interrupted,
                            "atomic rename cancelled",
                        ));
                    }
                    let remaining = policy.max_duration.saturating_sub(start.elapsed());
                    if remaining.is_zero() {
                        return Err(err);
                    }
                    std::thread::sleep(delay.min(remaining));
                    delay = delay.saturating_mul(2).min(max_backoff);
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = policy;
        fs::rename(from, to)
    }
}

/// Fsync the parent directory of `path` on Unix so rename/link directory entries are durable
/// across power loss. No-op (`Ok(())`) on non-Unix platforms.
pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = fs::File::open(dir_path)?;
        dir.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Outcome returned by the streaming writer passed to [`atomic_write_stream_with_cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicStreamOutcome {
    /// Flush, apply optional mtime/fsync, and atomically rename the temp file over `target`.
    Commit,
    /// Cleanly discard the staged temp file without touching `target`.
    Skip,
}

/// Atomically write `bytes` to `target` via a unique private (`0o600` on Unix) sibling temp
/// file (`.tmp.<pid>.<seq>`), optional `set_modified` and `sync_all`, and [`atomic_rename`].
///
/// Creates missing parent directories with private (`0o700` on Unix) permissions. Removes the
/// staged temp file on any error.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8], opts: AtomicWriteOptions) -> io::Result<()> {
    atomic_write_internal(target, bytes, opts, false, || false)
}

/// Cooperative-cancellation variant of [`atomic_write_bytes`].
pub fn atomic_write_with_cancel(
    target: &Path,
    bytes: &[u8],
    opts: AtomicWriteOptions,
    is_cancelled: impl FnMut() -> bool,
) -> io::Result<()> {
    atomic_write_internal(target, bytes, opts, false, is_cancelled)
}

/// Streaming cooperative-cancellation atomic file replacement.
///
/// Streams content directly into a private sibling temp file (`0o600` on Unix) without requiring a
/// full-file `Vec<u8>` buffer in memory. Returning [`AtomicStreamOutcome::Skip`] or any `Err`
/// removes the temp file cleanly without modifying `target`.
pub fn atomic_write_stream_with_cancel<F>(
    target: &Path,
    opts: AtomicWriteOptions,
    is_cancelled: impl FnMut() -> bool,
    write_fn: F,
) -> io::Result<AtomicStreamOutcome>
where
    F: FnOnce(&mut fs::File) -> io::Result<AtomicStreamOutcome>,
{
    atomic_write_stream_internal(target, opts, false, is_cancelled, write_fn)
}

/// Variant of [`atomic_write_bytes`] that copies permissions from an existing `target` file
/// onto the staged file before atomic replacement (intended for workspace source files where
/// existing mode bits like `0o644`/`0o755` must be preserved).
pub fn atomic_write_preserving_permissions(
    target: &Path,
    bytes: &[u8],
    opts: AtomicWriteOptions,
) -> io::Result<()> {
    atomic_write_internal(target, bytes, opts, true, || false)
}

fn atomic_write_internal(
    target: &Path,
    bytes: &[u8],
    opts: AtomicWriteOptions,
    preserve_existing_permissions: bool,
    is_cancelled: impl FnMut() -> bool,
) -> io::Result<()> {
    let _ = atomic_write_stream_internal(
        target,
        opts,
        preserve_existing_permissions,
        is_cancelled,
        |stage| {
            stage.write_all(bytes)?;
            Ok(AtomicStreamOutcome::Commit)
        },
    )?;
    Ok(())
}

fn atomic_write_stream_internal<F>(
    target: &Path,
    opts: AtomicWriteOptions,
    preserve_existing_permissions: bool,
    mut is_cancelled: impl FnMut() -> bool,
    write_fn: F,
) -> io::Result<AtomicStreamOutcome>
where
    F: FnOnce(&mut fs::File) -> io::Result<AtomicStreamOutcome>,
{
    if is_cancelled() {
        return Err(io::Error::new(
            ErrorKind::Interrupted,
            "atomic write cancelled",
        ));
    }

    let parent_dir = ensure_parent_dir(target)?;
    let (tmp_path, mut stage) = create_private_temp_file(parent_dir, ".tmp")?;

    let write_res = (|| -> io::Result<AtomicStreamOutcome> {
        let outcome = write_fn(&mut stage)?;
        if outcome == AtomicStreamOutcome::Skip {
            return Ok(AtomicStreamOutcome::Skip);
        }
        if let Some(mtime) = opts.preserve_mtime {
            stage.set_modified(mtime)?;
        }
        if opts.fsync {
            stage.sync_all()?;
        }
        Ok(AtomicStreamOutcome::Commit)
    })();
    drop(stage);

    match write_res {
        Err(err) => {
            remove_temp_best_effort(&tmp_path);
            return Err(err);
        }
        Ok(AtomicStreamOutcome::Skip) => {
            remove_temp_best_effort(&tmp_path);
            return Ok(AtomicStreamOutcome::Skip);
        }
        Ok(AtomicStreamOutcome::Commit) => {}
    }

    if preserve_existing_permissions {
        if let Ok(existing_meta) = fs::metadata(target) {
            if let Err(err) = fs::set_permissions(&tmp_path, existing_meta.permissions()) {
                remove_temp_best_effort(&tmp_path);
                return Err(err);
            }
        }
    }

    if is_cancelled() {
        remove_temp_best_effort(&tmp_path);
        return Err(io::Error::new(
            ErrorKind::Interrupted,
            "atomic write cancelled",
        ));
    }

    if let Err(err) = atomic_rename_with_cancel(&tmp_path, target, is_cancelled) {
        remove_temp_best_effort(&tmp_path);
        return Err(err);
    }

    if opts.fsync {
        let _ = sync_parent_dir(target);
    }
    Ok(AtomicStreamOutcome::Commit)
}

fn remove_temp_best_effort(tmp_path: &Path) {
    if fs::remove_file(tmp_path).is_err() {
        #[cfg(windows)]
        {
            if let Ok(mut perms) = fs::metadata(tmp_path).map(|m| m.permissions()) {
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(tmp_path, perms);
                    let _ = fs::remove_file(tmp_path);
                }
            }
        }
    }
}

/// Crash-atomic exclusive file creation: writes `bytes` to a unique private (`0o600` on Unix)
/// sibling temp file, optionally calls `sync_data`, and publishes at `target` via `hard_link`
/// so an existing target is never overwritten (fails with [`ErrorKind::AlreadyExists`]).
///
/// Falls back to [`open_private_create_new`] only when the underlying filesystem does not
/// support hard links (`Unsupported` or `PermissionDenied`).
pub fn create_exclusive_file_atomic(target: &Path, bytes: &[u8], fsync: bool) -> io::Result<()> {
    create_exclusive_file_atomic_with_unix_mode(target, bytes, fsync, None)
}

/// Exclusive creation with optional ordinary Unix permission bits.
/// Other platforms keep the private creation defaults.
pub fn create_exclusive_file_atomic_with_unix_mode(
    target: &Path,
    bytes: &[u8],
    fsync: bool,
    unix_mode: Option<u32>,
) -> io::Result<()> {
    let apply_mode = |file: &fs::File| -> io::Result<()> {
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
        #[cfg(not(unix))]
        let _ = (file, unix_mode);
        Ok(())
    };
    if fs::symlink_metadata(target).is_ok() {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!("target `{}` already exists", target.display()),
        ));
    }

    let parent_dir = ensure_parent_dir(target)?;
    let (tmp_path, mut stage) = create_private_temp_file(parent_dir, ".tmp")?;

    let write_res = (|| -> io::Result<()> {
        stage.write_all(bytes)?;
        if fsync {
            stage.sync_data()?;
        }
        apply_mode(&stage)
    })();
    drop(stage);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    match fs::hard_link(&tmp_path, target) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            if fsync {
                let _ = sync_parent_dir(target);
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::Unsupported | ErrorKind::PermissionDenied
            ) =>
        {
            let _ = fs::remove_file(&tmp_path);
            let mut direct = open_private_create_new(target)?;
            let direct_res = (|| -> io::Result<()> {
                direct.write_all(bytes)?;
                if fsync {
                    direct.sync_data()?;
                }
                // Fallback exposes the private file before chmod. Either failure removes it.
                apply_mode(&direct)
            })();
            drop(direct);
            if let Err(io_err) = direct_res {
                let _ = fs::remove_file(target);
                return Err(io_err);
            }
            if fsync {
                let _ = sync_parent_dir(target);
            }
            Ok(())
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

fn ensure_parent_dir(target: &Path) -> io::Result<&Path> {
    let parent = target.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("target path `{}` has no parent directory", target.display()),
        )
    })?;
    if parent.as_os_str().is_empty() {
        return Ok(Path::new("."));
    }
    create_private_dir_all(parent)?;
    Ok(parent)
}
