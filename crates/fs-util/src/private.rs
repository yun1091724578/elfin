//! Owner-only private directory (`0o700` on Unix) and file (`0o600` on Unix) primitives.
//!
//! # Platform Security Model
//!
//! - **Unix**: Newly created directories are created with mode `0o700` (`DirBuilderExt::mode`) and
//!   newly created files with mode `0o600` (`OpenOptionsExt::mode`), subject to process `umask`
//!   (which can only tighten permissions, never widen them). Pre-existing paths keep their current
//!   mode.
//! - **Windows**: Relies on the inherited NTFS DACL of the parent directory (typically under the
//!   current user's `%USERPROFILE%` / `%LOCALAPPDATA%` hierarchy, which restricts access to the
//!   owning user, `SYSTEM`, and `Administrators`). Because `elfin-fs` is a Tier-0 pure-`std` crate
//!   enforcing `#![forbid(unsafe_code)]` with zero external crate dependencies, it intentionally
//!   does not invoke Win32 `SECURITY_DESCRIPTOR` / `SetNamedSecurityInfoW` FFI directly; explicit
//!   per-path Windows NTFS DACL hardening is deferred to the Phase 3 audited OS ACL module.
//!   Callers storing sensitive host state on Windows must place files under a private user-profile
//!   directory and reject workspace-contained paths (see [`crate::is_path_inside_root`]).

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Create a directory tree recursively, applying owner-only `0o700` permissions on Unix
/// to newly created directories.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Open a brand-new file exclusively (`create_new(true)`) with owner-only `0o600` permissions
/// on Unix. Fails with [`ErrorKind::AlreadyExists`] if `path` already exists.
pub fn open_private_create_new(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Open a file for appending (`create(true).append(true)`) with owner-only `0o600` permissions
/// on Unix when newly created.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Open a file for reading and writing (`create(true).read(true).write(true).truncate(false)`)
/// with owner-only `0o600` permissions on Unix when newly created.
pub fn open_private_read_write(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Allocate a unique sibling temporary file `<dir>/<prefix>.<pid>.<seq>` using
/// [`open_private_create_new`] (`0o600` on Unix).
pub fn create_private_temp_file(dir: &Path, prefix: &str) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!("{prefix}.{pid}.{seq}"));
        match open_private_create_new(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        format!(
            "exhausted unique temp file retries under `{}`",
            dir.display()
        ),
    ))
}
