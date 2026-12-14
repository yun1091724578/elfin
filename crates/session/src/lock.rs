//! Corin `CancelToken` adapter over `elfin_fs::FileLockGuard` for cross-process OS exclusive
//! session locking (`#![forbid(unsafe_code)]`).
//!
//! Uses per-session sidecar `.lock` files rather than locking `.jsonl` directly so Windows can
//! safely create, append, truncate, and unlink `.jsonl` files while holding the lock without
//! hitting Win32 sharing violations.

use crate::error::{SessionStoreError, SessionStoreResult};
use corin::core::CancelToken;
use elfin_fs::LockAcquireError;
use std::path::Path;
use std::time::Duration;

/// RAII guard holding an OS-level exclusive file lock on a session `.lock` file.
pub(crate) struct FileLockGuard(elfin_fs::FileLockGuard);

impl FileLockGuard {
    /// Release this lock and safely prune the `.lock` sidecar when `session_path` no longer exists.
    pub(crate) fn release_and_prune_if_unused(self, session_path: &Path) {
        self.0.release_and_prune_if_unused(session_path);
    }
}

/// Outcome of acquiring a bounded-timeout exclusive lock during directory scanning.
pub(crate) enum BoundedLockOutcome {
    Acquired(FileLockGuard),
    TimedOut,
}

/// Acquire an exclusive cross-process OS lock on `lock_path`, polling cooperatively against
/// `cancel` when another process or store instance holds the lock.
pub(crate) fn acquire_exclusive_lock(
    lock_path: &Path,
    cancel: &CancelToken,
) -> SessionStoreResult<FileLockGuard> {
    elfin_fs::FileLockGuard::acquire_blocking(lock_path, Duration::MAX, || cancel.is_cancelled())
        .map(FileLockGuard)
        .map_err(|err| match err {
            LockAcquireError::Cancelled => {
                SessionStoreError::Cancelled("session lock acquisition cancelled".to_string())
            }
            LockAcquireError::Timeout { path, timeout } => SessionStoreError::Io(format!(
                "timed out after {}ms acquiring session lock `{}`",
                timeout.as_millis(),
                path.display()
            )),
            LockAcquireError::Io { path, source } => SessionStoreError::Io(format!(
                "lock session file `{}` failed: {source}",
                path.display()
            )),
        })
}

/// Acquire an exclusive cross-process OS lock on `lock_path` with a bounded `timeout`, polling
/// cooperatively against `cancel`.
///
/// Returns `Ok(BoundedLockOutcome::TimedOut)` if another owner holds the lock past `timeout`,
/// allowing directory scans to isolate and skip stalled entries without blocking indefinitely.
pub(crate) fn acquire_exclusive_lock_bounded(
    lock_path: &Path,
    timeout: Duration,
    cancel: &CancelToken,
) -> SessionStoreResult<BoundedLockOutcome> {
    match elfin_fs::FileLockGuard::acquire_blocking(lock_path, timeout, || cancel.is_cancelled()) {
        Ok(guard) => Ok(BoundedLockOutcome::Acquired(FileLockGuard(guard))),
        Err(LockAcquireError::Timeout { .. }) => Ok(BoundedLockOutcome::TimedOut),
        Err(LockAcquireError::Cancelled) => Err(SessionStoreError::Cancelled(
            "session lock acquisition cancelled".to_string(),
        )),
        Err(LockAcquireError::Io { path, source }) => Err(SessionStoreError::Io(format!(
            "lock session file `{}` failed: {source}",
            path.display()
        ))),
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
