#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-0 pure-`std` filesystem, OS exclusive locking, `PATH`/home helpers, and SHA-256
//! foundation for `elfin`.
//!
//! Provides:
//! - Private-permission (`0o700` dir / `0o600` file on Unix) creation helpers;
//! - Crash-safe atomic writes, exclusive atomic creation, and Windows-resilient atomic renames;
//! - Zero-`unsafe` cross-process OS exclusive file locks via `std::fs::File::try_lock()`;
//! - Cross-platform Windows verbatim path prefix stripping (`\\?\UNC\...` / `\\?\C:\...`),
//!   canonical ancestor/symlink containment helpers, and deterministic `.lock` sidecar paths;
//! - Strict `PATH` entry validation/sanitization, canonical user home-directory resolution, and
//!   atomic non-recursive unique private directory creation;
//! - Pure-`std` FIPS 180-4 SHA-256 incremental hasher and streaming/file hex helpers.
//!
//! Strictly zero external crate dependencies — enforced by `cargo xtask arch`.

pub mod atomic;
pub mod env_path;
pub mod lock;
pub mod path;
pub mod private;
pub mod sha256;

pub use atomic::{
    atomic_rename, atomic_rename_with_cancel, atomic_rename_with_policy, atomic_write_bytes,
    atomic_write_preserving_permissions, atomic_write_stream_with_cancel, atomic_write_with_cancel,
    create_exclusive_file_atomic, create_exclusive_file_atomic_with_unix_mode, sync_parent_dir,
    AtomicStreamOutcome, AtomicWriteOptions, RenameRetryPolicy,
};
pub use env_path::{
    create_unique_private_dir, create_unique_private_dir_with_rng, is_strict_absolute_path_entry,
    sanitize_path_env_value, user_home_dir, MAX_UNIQUE_PRIVATE_DIR_RETRIES,
};
pub use lock::{FileLockGuard, LockAcquireError};
pub use path::{
    canonical_stays_within_root, ensure_path_strictly_outside_root, is_path_inside_root,
    is_reparse_link, resolve_path_with_ancestors, sidecar_lock_path, strip_prefix_platform,
    strip_verbatim_prefix, strip_verbatim_prefix_str, OutsideWorkspacePath,
    DEFAULT_MAX_SYMLINK_HOPS,
};
pub use private::{
    create_private_dir_all, create_private_temp_file, open_private_append, open_private_create_new,
    open_private_read_write,
};
pub use sha256::{sha256_bytes_hex, sha256_file_hex, sha256_reader_hex, Sha256};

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
            let path =
                strip_verbatim_prefix(&std::env::temp_dir().canonicalize().unwrap()).join(format!(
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
        let skipped = atomic_write_stream_with_cancel(
            &target,
            AtomicWriteOptions::fast(),
            || false,
            |stage| {
                stage.write_all(b"should-not-replace")?;
                Ok(AtomicStreamOutcome::Skip)
            },
        )
        .unwrap();
        assert_eq!(skipped, AtomicStreamOutcome::Skip);
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"v\":1}\n");
        let committed = atomic_write_stream_with_cancel(
            &target,
            AtomicWriteOptions {
                fsync: true,
                preserve_mtime: Some(mtime),
            },
            || false,
            |stage| {
                stage.write_all(b"{\"v\":1}\n")?;
                Ok(AtomicStreamOutcome::Commit)
            },
        )
        .unwrap();
        assert_eq!(committed, AtomicStreamOutcome::Commit);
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
    fn exclusive_mode_is_platform_specific_and_never_overwrites() {
        let dir = TempDir::new("safe_mode");
        let p = dir.path.join("new");
        create_exclusive_file_atomic_with_unix_mode(&p, b"x", true, Some(0o7751)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(p.metadata().unwrap().permissions().mode() & 0o7777, 0o751);
        }
        #[cfg(windows)]
        assert!(!p.metadata().unwrap().permissions().readonly());
        assert!(create_exclusive_file_atomic_with_unix_mode(&p, b"y", false, Some(0)).is_err());
        assert_eq!(std::fs::read(p).unwrap(), b"x");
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

    #[test]
    fn sidecar_lock_path_preserves_extensions_and_handles_edge_cases() {
        assert_eq!(
            sidecar_lock_path(Path::new("/home/alice/.elfin/mcp_pins.json")),
            PathBuf::from("/home/alice/.elfin/mcp_pins.json.lock")
        );
        assert_eq!(
            sidecar_lock_path(Path::new("/home/alice/.elfin/trust.json")),
            PathBuf::from("/home/alice/.elfin/trust.json.lock")
        );
        assert_eq!(
            sidecar_lock_path(Path::new("settings.json")),
            PathBuf::from("settings.json.lock")
        );
        assert_eq!(
            sidecar_lock_path(Path::new("session")),
            PathBuf::from("session.lock")
        );
        assert_eq!(sidecar_lock_path(Path::new("")), PathBuf::from(".lock"));
        assert_eq!(sidecar_lock_path(Path::new("/")), PathBuf::from("/.lock"));
    }

    #[test]
    fn resolve_path_with_ancestors_handles_missing_children_traversal_and_rejects_invalid() {
        let root = TempDir::new("resolve_ancestors");
        let existing_sub = root.path.join("existing");
        create_private_dir_all(&existing_sub).unwrap();

        let canon_root = resolve_path_with_ancestors(&root.path, DEFAULT_MAX_SYMLINK_HOPS)
            .expect("existing root must resolve");
        assert!(
            !canon_root.to_string_lossy().starts_with(r"\\?\"),
            "resolved path must strip verbatim prefix: {}",
            canon_root.display()
        );

        let missing = root
            .path
            .join("existing")
            .join("missing_dir")
            .join("new.txt");
        let resolved_missing =
            resolve_path_with_ancestors(&missing, DEFAULT_MAX_SYMLINK_HOPS).unwrap();
        assert_eq!(
            resolved_missing,
            canon_root
                .join("existing")
                .join("missing_dir")
                .join("new.txt")
        );

        // Parent traversal through non-existent directory collapses lexically without skipping root.
        let collapsed = root
            .path
            .join("existing")
            .join("missing_dir")
            .join("..")
            .join("sibling.txt");
        let resolved_collapsed =
            resolve_path_with_ancestors(&collapsed, DEFAULT_MAX_SYMLINK_HOPS).unwrap();
        assert_eq!(
            resolved_collapsed,
            canon_root.join("existing").join("sibling.txt")
        );

        // Invalid inputs fail closed.
        assert!(resolve_path_with_ancestors(Path::new(""), DEFAULT_MAX_SYMLINK_HOPS).is_none());
        assert!(
            resolve_path_with_ancestors(Path::new("C:foo"), DEFAULT_MAX_SYMLINK_HOPS).is_none()
        );
        assert!(resolve_path_with_ancestors(Path::new("a\0b"), DEFAULT_MAX_SYMLINK_HOPS).is_none());
    }

    #[test]
    fn canonical_stays_within_root_and_is_path_inside_root_enforce_containment() {
        let parent = TempDir::new("containment_parent");
        let ws = parent.path.join("workspace");
        let ws_sibling = parent.path.join("workspace_evil");
        let outside = parent.path.join("host_state");
        create_private_dir_all(&ws).unwrap();
        create_private_dir_all(&ws_sibling).unwrap();
        create_private_dir_all(&outside).unwrap();

        let nested_file = ws.join("src").join("lib.rs");
        create_private_dir_all(nested_file.parent().unwrap()).unwrap();
        std::fs::write(&nested_file, b"// ok\n").unwrap();

        // Legitimate inside paths (existing, missing, relative, root itself).
        assert!(canonical_stays_within_root(&ws, &ws));
        assert!(canonical_stays_within_root(&ws, &nested_file));
        assert!(canonical_stays_within_root(
            &ws,
            &ws.join("nonexistent").join("deep").join("file.txt")
        ));
        assert!(canonical_stays_within_root(&ws, Path::new("src/lib.rs")));
        assert!(canonical_stays_within_root(
            &ws,
            Path::new("src/../src/missing.rs")
        ));
        assert!(canonical_stays_within_root(&ws, Path::new(".")));

        // Escapes, sibling prefix traps, tilde, drive-relative, and empty inputs must be rejected.
        assert!(!canonical_stays_within_root(&ws, Path::new("")));
        assert!(!canonical_stays_within_root(Path::new(""), &nested_file));
        assert!(!canonical_stays_within_root(&ws, Path::new("~")));
        assert!(!canonical_stays_within_root(&ws, Path::new("~/secret")));
        assert!(!canonical_stays_within_root(&ws, Path::new(r"~\secret")));
        assert!(!canonical_stays_within_root(&ws, Path::new("C:foo")));
        assert!(!canonical_stays_within_root(&ws, Path::new("c:sub\\file")));
        assert!(!canonical_stays_within_root(&ws, Path::new("C:")));
        assert!(!canonical_stays_within_root(&ws, Path::new("../outside")));
        assert!(!canonical_stays_within_root(
            &ws,
            Path::new("src/../../workspace_evil/file.txt")
        ));
        assert!(!canonical_stays_within_root(
            &ws,
            &ws.join("missing").join("..").join("..").join("host_state")
        ));
        assert!(!canonical_stays_within_root(
            &ws,
            &ws_sibling.join("file.txt")
        ));
        assert!(!canonical_stays_within_root(
            &ws,
            &outside.join("trust.json")
        ));

        // Host-state boundary helper (N6): detects workspace-contained paths and allows external.
        assert!(is_path_inside_root(&ws, &ws));
        assert!(is_path_inside_root(&ws, &ws.join("mcp_pins.json")));
        assert!(is_path_inside_root(
            &ws,
            &ws.join(".elfin").join("trust.json")
        ));
        assert!(!is_path_inside_root(&ws, &outside.join("trust.json")));
        assert!(!is_path_inside_root(&ws, &ws_sibling.join("settings.json")));
        assert!(!is_path_inside_root(&ws, Path::new("~")));
        assert!(!is_path_inside_root(&ws, Path::new("C:trust.json")));

        #[cfg(windows)]
        {
            // Case-insensitive matching on Windows, including non-existent subdirectories.
            let upper_ws = PathBuf::from(ws.to_string_lossy().to_ascii_uppercase());
            assert!(canonical_stays_within_root(
                &ws,
                &upper_ws.join("NEW_DIR").join("child.txt")
            ));
            assert!(is_path_inside_root(
                &ws,
                &upper_ws.join(".ELFIN").join("settings.json")
            ));
            let missing_root = parent.path.join("NotYetCreated");
            let missing_cand = parent
                .path
                .join("notyetcreated")
                .join("sub")
                .join("file.txt");
            assert!(canonical_stays_within_root(&missing_root, &missing_cand));
            assert!(is_path_inside_root(&missing_root, &missing_cand));
        }
    }

    #[test]
    fn symlink_escape_loop_and_hop_limit_fail_closed() {
        let parent = TempDir::new("symlink_safety");
        let ws = parent.path.join("ws");
        let outside = parent.path.join("outside");
        create_private_dir_all(&ws).unwrap();
        create_private_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();

        #[cfg(unix)]
        let try_symlink_dir = |src: &Path, dst: &Path| std::os::unix::fs::symlink(src, dst);
        #[cfg(windows)]
        let try_symlink_dir = |src: &Path, dst: &Path| std::os::windows::fs::symlink_dir(src, dst);

        let escape_link = ws.join("escape");
        if let Err(err) = try_symlink_dir(&outside, &escape_link) {
            #[cfg(windows)]
            if err.kind() == ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314) {
                return;
            }
            panic!("failed to create test symlink: {err}");
        }

        // Symlink pointing outside root must be rejected (both existing and missing children).
        assert!(!canonical_stays_within_root(
            &ws,
            &escape_link.join("secret.txt")
        ));
        assert!(!canonical_stays_within_root(
            &ws,
            &escape_link.join("nonexistent_new.txt")
        ));
        assert!(!canonical_stays_within_root(
            &ws,
            Path::new("escape/secret.txt")
        ));

        // Symlink outside root pointing into root is detected by is_path_inside_root.
        let inbound_link = outside.join("into_ws");
        try_symlink_dir(&ws, &inbound_link).unwrap();
        assert!(is_path_inside_root(
            &ws,
            &inbound_link.join("mcp_pins.json")
        ));

        // Symlink loop must fail closed with None / false.
        let loop_a = ws.join("loop_a");
        let loop_b = ws.join("loop_b");
        try_symlink_dir(&loop_b, &loop_a).unwrap();
        try_symlink_dir(&loop_a, &loop_b).unwrap();
        assert!(resolve_path_with_ancestors(&loop_a, DEFAULT_MAX_SYMLINK_HOPS).is_none());
        assert!(!canonical_stays_within_root(&ws, &loop_a));

        // Hop limit enforcement: chain of 3 hops succeeds at limit 3, fails closed at limit 2.
        let target_dir = ws.join("real_target");
        create_private_dir_all(&target_dir).unwrap();
        let hop1 = ws.join("hop1");
        let hop2 = ws.join("hop2");
        let hop3 = ws.join("hop3");
        try_symlink_dir(&target_dir, &hop1).unwrap();
        try_symlink_dir(&hop1, &hop2).unwrap();
        try_symlink_dir(&hop2, &hop3).unwrap();
        assert!(resolve_path_with_ancestors(&hop3, 2).is_none());
        let resolved = resolve_path_with_ancestors(&hop3, 3).expect("3 hops should fit limit 3");
        assert_eq!(
            resolved,
            resolve_path_with_ancestors(&target_dir, 0).unwrap()
        );
    }

    #[test]
    fn outside_workspace_path_capability_enforces_boundary_and_join_child() {
        let parent = TempDir::new("outside_cap");
        let ws = parent.path.join("workspace");
        let host_dir = parent.path.join("host_state");
        create_private_dir_all(&ws).unwrap();
        create_private_dir_all(&host_dir).unwrap();

        let cap = OutsideWorkspacePath::new(&ws, &host_dir).expect("outside dir must succeed");
        let child = cap
            .join_child(Path::new("nested/settings.json"))
            .expect("clean descendant under host dir must succeed");
        assert!(child.as_path().ends_with(Path::new("nested/settings.json")));

        // Inside-workspace paths and root itself are rejected.
        assert!(OutsideWorkspacePath::new(&ws, &ws).is_err());
        assert!(OutsideWorkspacePath::new(&ws, &ws.join(".elfin/trust.json")).is_err());

        // Malformed inputs fail closed both with and without a workspace root.
        for bad in [
            Path::new(""),
            Path::new("~"),
            Path::new("~/secret"),
            Path::new("C:relative.json"),
            Path::new("bad\0path"),
        ] {
            assert!(
                OutsideWorkspacePath::new(&ws, bad).is_err(),
                "must reject `{}` with workspace",
                bad.display()
            );
            assert!(
                OutsideWorkspacePath::new_optional_workspace(None, bad).is_err(),
                "must reject `{}` without workspace",
                bad.display()
            );
        }

        // `join_child` rejects traversal, empty, dot-only, tilde, drive-relative, and absolute.
        for bad_child in [
            Path::new(""),
            Path::new("."),
            Path::new("../workspace/trust.json"),
            Path::new("a/../../workspace/trust.json"),
            Path::new("~/trust.json"),
            Path::new("C:trust.json"),
            ws.as_path(),
        ] {
            assert!(
                cap.join_child(bad_child).is_err(),
                "join_child must reject `{}`",
                bad_child.display()
            );
        }

        // Optional workspace None still resolves clean absolute paths.
        let no_ws = OutsideWorkspacePath::new_optional_workspace(None, &host_dir.join("pins.json"))
            .expect("clean path without workspace must succeed");
        assert!(no_ws.as_path().ends_with("pins.json"));
    }
}
