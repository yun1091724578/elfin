//! Safe cross-process OS exclusive file locks built purely on `std::fs::File::try_lock()`
//! (Rust 1.89+, zero `unsafe` FFI).

use crate::private::{create_private_dir_all, open_private_read_write};
use std::fmt;
use std::fs::{File, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const INITIAL_BACKOFF: Duration = Duration::from_millis(2);
const MAX_BACKOFF: Duration = Duration::from_millis(10);

/// Error returned by [`FileLockGuard::acquire_blocking`].
#[derive(Debug)]
pub enum LockAcquireError {
    /// Acquisition was aborted because the cooperative cancellation callback returned `true`.
    Cancelled,
    /// Exclusive lock could not be obtained before `timeout` elapsed.
    Timeout { path: PathBuf, timeout: Duration },
    /// Underlying OS filesystem or locking I/O failure.
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for LockAcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("file lock acquisition cancelled"),
            Self::Timeout { path, timeout } => write!(
                f,
                "timed out after {}ms acquiring exclusive file lock `{}`",
                timeout.as_millis(),
                path.display()
            ),
            Self::Io { path, source } => {
                write!(
                    f,
                    "exclusive file lock `{}` failed: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for LockAcquireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Cancelled | Self::Timeout { .. } => None,
        }
    }
}

/// RAII guard holding an OS-level exclusive lock on a sidecar `.lock` file.
#[derive(Debug)]
pub struct FileLockGuard {
    file: File,
    path: PathBuf,
}

impl FileLockGuard {
    /// Path to the locked sidecar file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Attempt a single non-blocking exclusive lock acquisition on `lock_path`.
    ///
    /// Returns `Ok(Some(guard))` if acquired, `Ok(None)` if currently held by another owner,
    /// or `Err` on underlying OS I/O failure.
    pub fn try_acquire(lock_path: &Path) -> io::Result<Option<Self>> {
        ensure_lock_parent_dir(lock_path)?;
        let file = open_private_read_write(lock_path)?;
        match file.try_lock() {
            Ok(()) => {
                if !locked_file_matches_path(&file, lock_path) {
                    let _ = file.unlock();
                    return Ok(None);
                }
                Ok(Some(Self {
                    file,
                    path: lock_path.to_path_buf(),
                }))
            }
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(err)) => Err(err),
        }
    }

    /// Acquire an exclusive cross-process OS lock on `lock_path`, polling with bounded
    /// exponential backoff until acquired, `timeout` elapses, or `is_cancelled` returns `true`.
    ///
    /// Pass `Duration::MAX` as `timeout` to wait indefinitely until cancelled.
    pub fn acquire_blocking(
        lock_path: &Path,
        timeout: Duration,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<Self, LockAcquireError> {
        if is_cancelled() {
            return Err(LockAcquireError::Cancelled);
        }

        ensure_lock_parent_dir(lock_path).map_err(|source| LockAcquireError::Io {
            path: lock_path.to_path_buf(),
            source,
        })?;

        let start = Instant::now();
        let mut backoff = INITIAL_BACKOFF;

        loop {
            let file = open_lock_file_with_retry(lock_path, start, timeout, &mut is_cancelled)?;
            loop {
                if is_cancelled() {
                    return Err(LockAcquireError::Cancelled);
                }
                match file.try_lock() {
                    Ok(()) => {
                        if !locked_file_matches_path(&file, lock_path) {
                            let _ = file.unlock();
                            drop(file);
                            let elapsed = start.elapsed();
                            if elapsed >= timeout {
                                return Err(LockAcquireError::Timeout {
                                    path: lock_path.to_path_buf(),
                                    timeout,
                                });
                            }
                            let remaining = timeout.saturating_sub(elapsed);
                            std::thread::sleep(backoff.min(remaining));
                            backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                            break;
                        }
                        return Ok(Self {
                            file,
                            path: lock_path.to_path_buf(),
                        });
                    }
                    Err(TryLockError::WouldBlock) => {
                        let elapsed = start.elapsed();
                        if elapsed >= timeout {
                            return Err(LockAcquireError::Timeout {
                                path: lock_path.to_path_buf(),
                                timeout,
                            });
                        }
                        let remaining = timeout.saturating_sub(elapsed);
                        std::thread::sleep(backoff.min(remaining));
                        backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                    }
                    Err(TryLockError::Error(err)) => {
                        if err.kind() == ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(LockAcquireError::Io {
                            path: lock_path.to_path_buf(),
                            source: err,
                        });
                    }
                }
            }
        }
    }

    /// Release this lock and safely prune the sidecar `.lock` file when `protected_path` no
    /// longer exists.
    ///
    /// - On Unix, unlinks the sidecar *while still holding the exclusive lock* (safe because
    ///   [`Self::acquire_blocking`] verifies `(dev, ino)` against `stat(lock_path)` after
    ///   locking).
    /// - On Windows, releases the lock cleanly and leaves the 0-byte sidecar in place so
    ///   concurrent openers never hit `ERROR_DELETE_PENDING` / `ERROR_ACCESS_DENIED` races.
    pub fn release_and_prune_if_unused(self, protected_path: &Path) {
        #[cfg(unix)]
        {
            if !protected_path.exists() {
                let _ = std::fs::remove_file(&self.path);
            }
            drop(self);
        }
        #[cfg(not(unix))]
        {
            let _ = protected_path;
            drop(self);
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn ensure_lock_parent_dir(lock_path: &Path) -> io::Result<()> {
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_dir_all(parent)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn open_lock_file_with_retry(
    lock_path: &Path,
    _start: Instant,
    _timeout: Duration,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<File, LockAcquireError> {
    if is_cancelled() {
        return Err(LockAcquireError::Cancelled);
    }
    open_private_read_write(lock_path).map_err(|source| LockAcquireError::Io {
        path: lock_path.to_path_buf(),
        source,
    })
}

#[cfg(windows)]
fn open_lock_file_with_retry(
    lock_path: &Path,
    start: Instant,
    timeout: Duration,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<File, LockAcquireError> {
    let mut backoff = INITIAL_BACKOFF;
    let mut access_denied_retries = 0u8;

    loop {
        if is_cancelled() {
            return Err(LockAcquireError::Cancelled);
        }
        match open_private_read_write(lock_path) {
            Ok(file) => return Ok(file),
            Err(err) => {
                const ERROR_ACCESS_DENIED: i32 = 5;
                const ERROR_SHARING_VIOLATION: i32 = 32;

                let should_retry = match err.raw_os_error() {
                    Some(ERROR_SHARING_VIOLATION) => true,
                    Some(ERROR_ACCESS_DENIED)
                        if access_denied_retries < 5
                            && !std::fs::symlink_metadata(lock_path).is_ok_and(|m| m.is_dir()) =>
                    {
                        access_denied_retries += 1;
                        true
                    }
                    _ => false,
                };
                if should_retry {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(LockAcquireError::Timeout {
                            path: lock_path.to_path_buf(),
                            timeout,
                        });
                    }
                    let remaining = timeout.saturating_sub(elapsed);
                    std::thread::sleep(backoff.min(remaining));
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                    continue;
                }
                return Err(LockAcquireError::Io {
                    path: lock_path.to_path_buf(),
                    source: err,
                });
            }
        }
    }
}

fn locked_file_matches_path(file: &File, lock_path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(fd_meta) = file.metadata() else {
            return false;
        };
        let Ok(path_meta) = std::fs::symlink_metadata(lock_path) else {
            return false;
        };
        if path_meta.file_type().is_symlink() {
            return false;
        }
        fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (file, lock_path);
        true
    }
}
