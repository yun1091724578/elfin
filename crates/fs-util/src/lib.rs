#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-0 pure-`std` filesystem & OS exclusive locking foundation for `elfin`.
//!
//! Provides:
//! - Private-permission (`0o700` dir / `0o600` file on Unix) creation helpers;
//! - Crash-safe atomic writes, exclusive atomic creation, and Windows-resilient atomic renames;
//! - Zero-`unsafe` cross-process OS exclusive file locks via `std::fs::File::try_lock()`;
//! - Cross-platform Windows verbatim path prefix stripping (`\\?\UNC\...` / `\\?\C:\...`).
//!
//! Strictly zero external crate dependencies — enforced by `cargo xtask arch`.

pub mod atomic;
pub mod lock;
pub mod path;
pub mod private;

pub use atomic::{
    atomic_rename, atomic_rename_with_cancel, atomic_rename_with_policy, atomic_write_bytes,
    atomic_write_preserving_permissions, atomic_write_with_cancel, create_exclusive_file_atomic,
    sync_parent_dir, AtomicWriteOptions, RenameRetryPolicy,
};
pub use lock::{FileLockGuard, LockAcquireError};
pub use path::{strip_verbatim_prefix, strip_verbatim_prefix_str};
pub use private::{
    create_private_dir_all, create_private_temp_file, open_private_append, open_private_create_new,
    open_private_read_write,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elfin_fs_test_{label}_{}_{}_{}",
                std::process::id(),
                seq,
                nanos
            ));
            let _ = std::fs::remove_dir_all(&path);
            create_private_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn private_dir_and_file_openers_enforce_semantics_and_unix_modes() {
        let root = TempDir::new("private");
        let nested = root.path.join("a").join("b");
        create_private_dir_all(&nested).unwrap();
        // Idempotent when directory already exists.
        create_private_dir_all(&nested).unwrap();

        let new_file = nested.join("only_once.txt");
        {
            let mut f = open_private_create_new(&new_file).unwrap();
            f.write_all(b"first").unwrap();
        }
        let err = open_private_create_new(&new_file).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);

        let append_file = nested.join("append.log");
        {
            let mut f = open_private_append(&append_file).unwrap();
            f.write_all(b"line1\n").unwrap();
        }
        {
            let mut f = open_private_append(&append_file).unwrap();
            f.write_all(b"line2\n").unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&append_file).unwrap(),
            "line1\nline2\n"
        );

        let rw_file = nested.join("rw.dat");
        {
            let mut f = open_private_read_write(&rw_file).unwrap();
            f.write_all(b"hello").unwrap();
        }
        {
            let mut f = open_private_read_write(&rw_file).unwrap();
            let mut buf = String::new();
            f.read_to_string(&mut buf).unwrap();
            assert_eq!(buf, "hello");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            for path in [&new_file, &append_file, &rw_file] {
                let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "expected 0o600 for {}", path.display());
            }
        }
    }

    #[test]
    fn atomic_write_creates_parents_replaces_atomically_and_cleans_up_on_error() {
        let root = TempDir::new("atomic_write");
        let target = root.path.join("sub").join("config.json");
        let mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        atomic_write_bytes(
            &target,
            b"{\"v\":1}\n",
            AtomicWriteOptions {
                fsync: true,
                preserve_mtime: Some(mtime),
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"v\":1}\n");
        let recorded = std::fs::metadata(&target).unwrap().modified().unwrap();
        assert_eq!(
            recorded.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1_700_000_000
        );

        // Overwrite atomically with new contents.
        atomic_write_bytes(&target, b"{\"v\":2}\n", AtomicWriteOptions::fast()).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"v\":2}\n");

        // Pre-cancelled write fails with Interrupted without touching target or leaving temp files.
        let cancel_err =
            atomic_write_with_cancel(&target, b"{\"v\":3}\n", AtomicWriteOptions::fast(), || true)
                .unwrap_err();
        assert_eq!(cancel_err.kind(), ErrorKind::Interrupted);
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"v\":2}\n");

        // Replacing an existing directory fails fast and cleans up the staged temp file.
        let blocker_dir = root.path.join("sub").join("dir_target");
        create_private_dir_all(&blocker_dir).unwrap();
        let err = atomic_write_bytes(&blocker_dir, b"nope", AtomicWriteOptions::fast())
            .expect_err("replacing a directory must fail");
        assert_ne!(err.kind(), ErrorKind::Interrupted);
        assert!(blocker_dir.is_dir());

        let leftovers: Vec<_> = std::fs::read_dir(root.path.join("sub"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files must be cleaned up: {leftovers:?}"
        );
    }

    #[test]
    fn create_exclusive_file_atomic_never_overwrites_existing_target() {
        let root = TempDir::new("exclusive");
        let target = root.path.join("nested").join("art.txt");

        create_exclusive_file_atomic(&target, b"immutable-v1", true).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"immutable-v1");

        let err = create_exclusive_file_atomic(&target, b"overwrite-attempt", true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&target).unwrap(), b"immutable-v1");

        let leftovers: Vec<_> = std::fs::read_dir(root.path.join("nested"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn atomic_rename_honors_cancellation_and_sync_parent_dir_succeeds() {
        let root = TempDir::new("rename");
        let src = root.path.join("src.txt");
        let dst = root.path.join("dst.txt");
        std::fs::write(&src, b"payload").unwrap();

        let err = atomic_rename_with_cancel(&src, &dst, || true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Interrupted);
        assert!(src.exists());
        assert!(!dst.exists());

        atomic_rename(&src, &dst).unwrap();
        sync_parent_dir(&dst).unwrap();
        assert!(!src.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload");
    }

    #[test]
    fn file_lock_guard_enforces_mutual_exclusion_timeout_and_cancel() {
        let root = TempDir::new("lock");
        let lock_path = root.path.join("locks").join("session.lock");

        // Pre-cancelled acquisition fails immediately.
        let precancel =
            FileLockGuard::acquire_blocking(&lock_path, Duration::from_secs(1), || true);
        assert!(matches!(precancel, Err(LockAcquireError::Cancelled)));

        let guard =
            FileLockGuard::acquire_blocking(&lock_path, Duration::from_secs(1), || false).unwrap();
        assert_eq!(guard.path(), lock_path.as_path());

        // Non-blocking try_acquire observes contention.
        assert!(FileLockGuard::try_acquire(&lock_path).unwrap().is_none());

        // Short timeout fails with Timeout while held.
        let timed =
            FileLockGuard::acquire_blocking(&lock_path, Duration::from_millis(25), || false);
        assert!(matches!(timed, Err(LockAcquireError::Timeout { .. })));

        // Contended waiter aborts cooperatively on cancel.
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_clone = Arc::clone(&cancel_flag);
        let ready = Arc::new(Barrier::new(2));
        let ready_clone = Arc::clone(&ready);
        let path_for_cancel = lock_path.clone();
        let cancel_thread = std::thread::spawn(move || {
            ready_clone.wait();
            FileLockGuard::acquire_blocking(&path_for_cancel, Duration::from_secs(5), || {
                cancel_clone.load(Ordering::Acquire)
            })
        });
        ready.wait();
        std::thread::sleep(Duration::from_millis(20));
        cancel_flag.store(true, Ordering::Release);
        assert!(matches!(
            cancel_thread.join().unwrap(),
            Err(LockAcquireError::Cancelled)
        ));

        // Second waiter blocks until guard is dropped, then acquires cleanly.
        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_clone = Arc::clone(&acquired);
        let ready2 = Arc::new(Barrier::new(2));
        let ready2_clone = Arc::clone(&ready2);
        let path_for_waiter = lock_path.clone();
        let waiter = std::thread::spawn(move || {
            ready2_clone.wait();
            let _g2 =
                FileLockGuard::acquire_blocking(&path_for_waiter, Duration::from_secs(5), || false)
                    .unwrap();
            acquired_clone.store(true, Ordering::Release);
        });
        ready2.wait();
        std::thread::sleep(Duration::from_millis(25));
        assert!(
            !acquired.load(Ordering::Acquire),
            "second thread must block while first guard is held"
        );
        drop(guard);
        waiter.join().unwrap();
        assert!(acquired.load(Ordering::Acquire));

        // Optional prune releases cleanly.
        let guard3 = FileLockGuard::try_acquire(&lock_path).unwrap().unwrap();
        let missing_session = root.path.join("deleted.jsonl");
        guard3.release_and_prune_if_unused(&missing_session);
        #[cfg(unix)]
        assert!(!lock_path.exists());
    }

    #[test]
    fn strip_verbatim_prefix_handles_drive_unc_and_normal_paths() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Users\alice\repo")),
            PathBuf::from(r"C:\Users\alice\repo")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\unc\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Users\alice\repo")),
            PathBuf::from(r"C:\Users\alice\repo")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new("/home/alice/repo")),
            PathBuf::from("/home/alice/repo")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\")),
            PathBuf::from(r"\\?\")
        );
    }

    #[test]
    fn atomic_write_preserving_permissions_and_lock_error_paths() {
        let root = TempDir::new("perms_and_errors");
        let target = root.path.join("script.sh");
        std::fs::write(&target, b"#!/bin/sh\necho old\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        atomic_write_preserving_permissions(
            &target,
            b"#!/bin/sh\necho new\n",
            AtomicWriteOptions::durable(),
        )
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"#!/bin/sh\necho new\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // Zero-timeout lock acquisition on a held lock fails immediately with Timeout.
        let lock_path = root.path.join("zero.lock");
        let _guard =
            FileLockGuard::acquire_blocking(&lock_path, Duration::from_secs(1), || false).unwrap();
        let err = FileLockGuard::acquire_blocking(&lock_path, Duration::ZERO, || false)
            .expect_err("zero timeout on held lock must time out");
        assert!(matches!(err, LockAcquireError::Timeout { .. }));
        assert!(err.to_string().contains("timed out"));

        // Lock acquisition against an existing directory fails fast with Io.
        let dir_path = root.path.join("dir_as_lock");
        create_private_dir_all(&dir_path).unwrap();
        let dir_err = FileLockGuard::acquire_blocking(&dir_path, Duration::from_secs(1), || false)
            .expect_err("directory path must fail with Io");
        assert!(matches!(dir_err, LockAcquireError::Io { .. }));
        assert!(std::error::Error::source(&dir_err).is_some());
    }
}
