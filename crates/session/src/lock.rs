//! Zero-dependency cross-process OS exclusive file locks with cooperative cancellation.
//!
//! Uses per-session sidecar `.lock` files rather than locking `.jsonl` directly so Windows can
//! safely create, append, truncate, and unlink `.jsonl` files while holding the lock without
//! hitting Win32 sharing violations.

use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

const INITIAL_BACKOFF_MS: u64 = 2;
const MAX_BACKOFF_MS: u64 = 10;

/// RAII guard holding an OS-level exclusive file lock on a session `.lock` file.
pub(crate) struct FileLockGuard {
    file: File,
    path: PathBuf,
}

impl FileLockGuard {
    /// Release this lock and safely unlink the `.lock` sidecar if `session_path` no longer exists
    /// and no other writer is using the lock.
    ///
    /// - On Unix, the sidecar is unlinked *while still holding* `flock` (safe because
    ///   [`acquire_exclusive_lock`] verifies `(dev, ino)` against `stat(lock_path)` after locking).
    /// - On Windows, the lock is dropped first and the sidecar is only removed via an exclusive
    ///   `share_mode(0)` + `FILE_FLAG_DELETE_ON_CLOSE` open so an active waiter is never disturbed.
    pub(crate) fn release_and_prune_if_unused(self, session_path: &Path) {
        #[cfg(unix)]
        {
            if !session_path.exists() {
                let _ = std::fs::remove_file(&self.path);
            }
            drop(self);
        }
        #[cfg(windows)]
        {
            let lock_path = self.path.clone();
            drop(self);
            if !session_path.exists() {
                sys::try_delete_idle_lock(&lock_path);
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = session_path;
            drop(self);
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        sys::unlock(&self.file);
    }
}

fn open_lock_file(lock_path: &Path, cancel: &CancelToken) -> SessionStoreResult<File> {
    let mut backoff_ms = INITIAL_BACKOFF_MS;
    #[cfg(windows)]
    let mut access_denied_retries = 0u8;
    loop {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session lock acquisition cancelled".to_string(),
            ));
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(lock_path) {
            Ok(file) => return Ok(file),
            Err(e) => {
                #[cfg(windows)]
                {
                    const ERROR_SHARING_VIOLATION: i32 = 32;
                    const ERROR_ACCESS_DENIED: i32 = 5;
                    match e.raw_os_error() {
                        Some(ERROR_SHARING_VIOLATION) => {
                            std::thread::sleep(Duration::from_millis(backoff_ms));
                            backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                            continue;
                        }
                        Some(ERROR_ACCESS_DENIED) if access_denied_retries < 5 => {
                            access_denied_retries += 1;
                            std::thread::sleep(Duration::from_millis(backoff_ms));
                            backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                            continue;
                        }
                        _ => {}
                    }
                }
                let _ = &mut backoff_ms;
                return Err(SessionStoreError::Io(format!(
                    "open session lock file `{}` failed: {e}",
                    lock_path.display()
                )));
            }
        }
    }
}

/// Acquire an exclusive cross-process OS lock on `lock_path`, polling cooperatively against
/// `cancel` when another process or store instance holds the lock.
pub(crate) fn acquire_exclusive_lock(
    lock_path: &Path,
    cancel: &CancelToken,
) -> SessionStoreResult<FileLockGuard> {
    if cancel.is_cancelled() {
        return Err(SessionStoreError::Cancelled(
            "session lock acquisition cancelled".to_string(),
        ));
    }

    let mut backoff_ms = INITIAL_BACKOFF_MS;
    loop {
        let file = open_lock_file(lock_path, cancel)?;
        loop {
            if cancel.is_cancelled() {
                return Err(SessionStoreError::Cancelled(
                    "session lock wait cancelled".to_string(),
                ));
            }
            match sys::try_lock_exclusive(&file) {
                Ok(true) => {
                    if !sys::locked_file_matches_path(&file, lock_path) {
                        sys::unlock(&file);
                        drop(file);
                        break;
                    }
                    return Ok(FileLockGuard {
                        file,
                        path: lock_path.to_path_buf(),
                    });
                }
                Ok(false) => {
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                }
                Err(e) => {
                    return Err(SessionStoreError::Io(format!(
                        "lock session file `{}` failed: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut core::ffi::c_void;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    const ERROR_IO_PENDING: i32 = 997;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h_file: Handle,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;

        fn UnlockFileEx(
            h_file: Handle,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    pub(super) fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: core::ptr::null_mut(),
        };
        // SAFETY: `file` owns a live Win32 handle for the entire call and `overlapped` is a
        // properly zero-initialized OVERLAPPED struct on the stack.
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok != 0 {
            Ok(true)
        } else {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_LOCK_VIOLATION | ERROR_IO_PENDING) => Ok(false),
                _ => Err(err),
            }
        }
    }

    pub(super) fn unlock(file: &File) {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: core::ptr::null_mut(),
        };
        // SAFETY: `file` owns a live Win32 handle; best-effort unlock before handle close.
        unsafe {
            let _ = UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut overlapped);
        }
    }

    pub(super) fn try_delete_idle_lock(lock_path: &std::path::Path) {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(lock_path);
    }

    pub(super) fn locked_file_matches_path(_file: &File, _lock_path: &std::path::Path) -> bool {
        true
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod sys {
    use std::fs::File;
    use std::os::unix::io::AsRawFd;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    pub(super) fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
        loop {
            // SAFETY: `file` owns a live POSIX fd for the duration of `flock`.
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc == 0 {
                return Ok(true);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
    }

    pub(super) fn unlock(file: &File) {
        // SAFETY: `file` owns a live POSIX fd; best-effort unlock before close.
        unsafe {
            let _ = flock(file.as_raw_fd(), LOCK_UN);
        }
    }

    pub(super) fn locked_file_matches_path(file: &File, lock_path: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(fd_meta) = file.metadata() else {
            return false;
        };
        let Ok(path_meta) = std::fs::metadata(lock_path) else {
            return false;
        };
        fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_lock_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "elfin_session_lock_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("session.lock")
    }

    #[test]
    fn acquire_exclusive_lock_respects_pre_cancelled_token() {
        let lock_path = temp_lock_path("precancel");
        let cancel = CancelToken::new();
        cancel.cancel();
        let err = match acquire_exclusive_lock(&lock_path, &cancel) {
            Ok(_) => panic!("pre-cancelled token must fail lock acquisition"),
            Err(e) => e,
        };
        assert!(matches!(err, SessionStoreError::Cancelled(_)), "{err:?}");
        if let Some(dir) = lock_path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn acquire_exclusive_lock_serializes_concurrent_holders_and_releases_on_drop() {
        let lock_path = temp_lock_path("serialize");
        let cancel = CancelToken::new();
        let guard = acquire_exclusive_lock(&lock_path, &cancel).unwrap();

        let acquired_after_drop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let acquired_clone = Arc::clone(&acquired_after_drop);
        let ready = Arc::new(Barrier::new(2));
        let ready_clone = Arc::clone(&ready);
        let path_clone = lock_path.clone();

        let handle = std::thread::spawn(move || {
            ready_clone.wait();
            let t_cancel = CancelToken::new();
            let _g2 = acquire_exclusive_lock(&path_clone, &t_cancel).unwrap();
            acquired_clone.store(true, std::sync::atomic::Ordering::Release);
        });

        ready.wait();
        std::thread::sleep(Duration::from_millis(25));
        assert!(
            !acquired_after_drop.load(std::sync::atomic::Ordering::Acquire),
            "second thread must block while first guard is held"
        );
        drop(guard);
        handle.join().unwrap();
        assert!(acquired_after_drop.load(std::sync::atomic::Ordering::Acquire));

        if let Some(dir) = lock_path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn acquire_exclusive_lock_aborts_contended_waiter_on_cancel() {
        let lock_path = temp_lock_path("contended_cancel");
        let hold_cancel = CancelToken::new();
        let _guard = acquire_exclusive_lock(&lock_path, &hold_cancel).unwrap();

        let waiter_cancel = CancelToken::new();
        let waiter_cancel_clone = waiter_cancel.clone();
        let path_clone = lock_path.clone();
        let ready = Arc::new(Barrier::new(2));
        let ready_clone = Arc::clone(&ready);

        let handle = std::thread::spawn(move || {
            ready_clone.wait();
            acquire_exclusive_lock(&path_clone, &waiter_cancel_clone).map(|_| ())
        });

        ready.wait();
        std::thread::sleep(Duration::from_millis(20));
        waiter_cancel.cancel();

        let res = handle.join().unwrap();
        assert!(
            matches!(res, Err(SessionStoreError::Cancelled(_))),
            "expected Cancelled while waiting on held lock, got {res:?}"
        );

        drop(_guard);
        if let Some(dir) = lock_path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
