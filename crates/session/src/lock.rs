//! Zero-dependency cross-process OS exclusive file locks with cooperative cancellation.
//!
//! Uses per-session sidecar `.lock` files rather than locking `.jsonl` directly so Windows can
//! safely create, append, truncate, and unlink `.jsonl` files while holding the lock without
//! hitting Win32 sharing violations.

use crate::error::{SessionStoreError, SessionStoreResult};
use cordis::core::CancelToken;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::Duration;

const INITIAL_BACKOFF_MS: u64 = 2;
const MAX_BACKOFF_MS: u64 = 10;

/// RAII guard holding an OS-level exclusive file lock on a session `.lock` file.
pub(crate) struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        sys::unlock(&self.file);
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

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| {
            SessionStoreError::Io(format!(
                "open session lock file `{}` failed: {e}",
                lock_path.display()
            ))
        })?;

    let mut backoff_ms = INITIAL_BACKOFF_MS;
    loop {
        if cancel.is_cancelled() {
            return Err(SessionStoreError::Cancelled(
                "session lock wait cancelled".to_string(),
            ));
        }
        match sys::try_lock_exclusive(&file) {
            Ok(true) => return Ok(FileLockGuard { file }),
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

#[cfg(windows)]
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
}

#[cfg(unix)]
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
}
