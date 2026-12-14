//! Cross-platform `PATH` sanitization, canonical user home-directory resolution, and atomic
//! unique private directory creation (`0o700` on Unix, non-recursive `create_dir`).

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
#[cfg(windows)]
use std::path::Component;
use std::path::{Path, PathBuf};

/// Maximum attempts performed by [`create_unique_private_dir_with_rng`] when retrying
/// [`ErrorKind::AlreadyExists`] collisions.
pub const MAX_UNIQUE_PRIVATE_DIR_RETRIES: usize = 8;

fn is_strict_absolute_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    #[cfg(windows)]
    {
        matches!(path.components().next(), Some(Component::Prefix(_))) && path.has_root()
    }
    #[cfg(not(windows))]
    {
        path.has_root()
    }
}

/// Returns `true` iff `entry` is a strict, non-empty absolute path suitable for `PATH`.
///
/// Rejects empty or whitespace-only entries, relative paths (`.`, `./bin`, `bin`, `../tools`),
/// Windows drive-relative paths (`C:foo`), and Windows rootless paths (`\bin`, `/bin`).
/// On Windows, requires both a `Prefix` component (drive, UNC, or verbatim) and a root separator.
pub fn is_strict_absolute_path_entry(entry: &OsStr) -> bool {
    if entry.is_empty() {
        return false;
    }
    match entry.to_str() {
        Some(s) => {
            let trimmed = s.trim().trim_matches('"').trim();
            !trimmed.is_empty() && is_strict_absolute_path(Path::new(trimmed))
        }
        None => is_strict_absolute_path(Path::new(entry)),
    }
}

/// Sanitize a `PATH` environment variable value by splitting via [`std::env::split_paths`],
/// retaining only entries accepted by [`is_strict_absolute_path_entry`], and re-joining via
/// [`std::env::join_paths`] (failing closed to an empty [`OsString`] if joining fails).
pub fn sanitize_path_env_value(value: &OsStr) -> OsString {
    let kept: Vec<PathBuf> = std::env::split_paths(value)
        .filter(|entry| is_strict_absolute_path_entry(entry.as_os_str()))
        .collect();
    std::env::join_paths(&kept).unwrap_or_default()
}

fn non_empty_env_path(val: Option<&OsStr>) -> Option<PathBuf> {
    let raw = val?;
    if raw.is_empty() {
        return None;
    }
    if let Some(s) = raw.to_str() {
        if s.trim().is_empty() {
            return None;
        }
    }
    Some(PathBuf::from(raw))
}

fn resolve_user_home_dir(userprofile: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        non_empty_env_path(userprofile).or_else(|| non_empty_env_path(home))
    }
    #[cfg(not(windows))]
    {
        let _ = userprofile;
        non_empty_env_path(home)
    }
}

/// Canonical user home directory resolver.
///
/// - On Windows: checks `USERPROFILE`, falling back to `HOME`.
/// - On Unix: checks `HOME`.
///
/// Empty and whitespace-only environment values are rejected and return `None`.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let userprofile = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let userprofile: Option<OsString> = None;
    let home = std::env::var_os("HOME");
    resolve_user_home_dir(userprofile.as_deref(), home.as_deref())
}

fn validate_dir_prefix(prefix: &str) -> io::Result<()> {
    if prefix.is_empty() || prefix == "." || prefix == ".." || prefix.contains(['/', '\\', '\0']) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unique private directory prefix must be a single safe path segment",
        ));
    }
    Ok(())
}

fn validate_random_hex(random_hex: &str) -> io::Result<()> {
    if random_hex.is_empty() || !random_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unique private directory random_hex must be non-empty ASCII hexadecimal",
        ));
    }
    Ok(())
}

/// Atomically create `<parent>/<prefix>-<random_hex>` using non-recursive directory creation
/// (`DirBuilder::new().recursive(false).mode(0o700)` on Unix; `fs::create_dir` on Windows).
///
/// Because creation is non-recursive and atomic, any pre-existing directory, file, or symlink
/// planted at the target path fails immediately with [`ErrorKind::AlreadyExists`] without
/// following symlinks (closing `/tmp` TOCTOU races).
pub fn create_unique_private_dir(
    parent: &Path,
    prefix: &str,
    random_hex: &str,
) -> io::Result<PathBuf> {
    validate_dir_prefix(prefix)?;
    validate_random_hex(random_hex)?;

    let target = parent.join(format!("{prefix}-{random_hex}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false).mode(0o700);
        builder.create(&target)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(&target)?;
    }
    Ok(target)
}

/// Retry [`create_unique_private_dir`] up to [`MAX_UNIQUE_PRIVATE_DIR_RETRIES`] (8) times using
/// caller-supplied CSPRNG hex strings, retrying **only** on [`ErrorKind::AlreadyExists`].
///
/// Any other error from `gen_hex` or directory creation (e.g. [`ErrorKind::NotFound`],
/// [`ErrorKind::PermissionDenied`], [`ErrorKind::InvalidInput`]) is returned immediately.
pub fn create_unique_private_dir_with_rng<F>(
    parent: &Path,
    prefix: &str,
    mut gen_hex: F,
) -> io::Result<PathBuf>
where
    F: FnMut() -> io::Result<String>,
{
    validate_dir_prefix(prefix)?;
    for _ in 0..MAX_UNIQUE_PRIVATE_DIR_RETRIES {
        let random_hex = gen_hex()?;
        match create_unique_private_dir(parent, prefix, &random_hex) {
            Ok(path) => return Ok(path),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        format!(
            "exhausted {MAX_UNIQUE_PRIVATE_DIR_RETRIES} retries creating unique private directory under `{}`",
            parent.display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static ENV_PATH_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let seq = ENV_PATH_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elfin_fs_env_path_{label}_{}_{}_{}",
                std::process::id(),
                seq,
                nanos
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn is_strict_absolute_path_entry_rejects_relative_and_invalid_entries() {
        for rejected in [
            "",
            "   ",
            "\"\"",
            ".",
            "./bin",
            "bin",
            "../tools",
            "C:foo",
            "c:bar\\baz",
            r"\bin",
        ] {
            assert!(
                !is_strict_absolute_path_entry(OsStr::new(rejected)),
                "expected `{rejected}` to be rejected"
            );
        }

        #[cfg(windows)]
        {
            assert!(!is_strict_absolute_path_entry(OsStr::new("/bin")));
            assert!(!is_strict_absolute_path_entry(OsStr::new("/usr/local/bin")));
            assert!(is_strict_absolute_path_entry(OsStr::new(
                r"C:\Windows\System32"
            )));
            assert!(is_strict_absolute_path_entry(OsStr::new(
                r#""C:\Program Files\Git\bin""#
            )));
            assert!(is_strict_absolute_path_entry(OsStr::new(
                r"\\server\share\bin"
            )));
            assert!(is_strict_absolute_path_entry(OsStr::new(r"\\?\C:\bin")));
        }

        #[cfg(not(windows))]
        {
            assert!(is_strict_absolute_path_entry(OsStr::new("/usr/bin")));
            assert!(is_strict_absolute_path_entry(OsStr::new(
                "  /usr/local/bin  "
            )));
            assert!(is_strict_absolute_path_entry(OsStr::new("\"/opt/bin\"")));
        }
    }

    #[test]
    fn sanitize_path_env_value_keeps_only_strict_absolute_entries() {
        #[cfg(windows)]
        {
            let raw = OsStr::new(r";.;./bin;bin;../tools;C:foo;\bin;C:\Windows\System32;C:\Tools");
            let sanitized = sanitize_path_env_value(raw);
            let entries: Vec<PathBuf> = std::env::split_paths(&sanitized).collect();
            assert_eq!(
                entries,
                vec![
                    PathBuf::from(r"C:\Windows\System32"),
                    PathBuf::from(r"C:\Tools"),
                ]
            );
        }

        #[cfg(not(windows))]
        {
            let raw = OsStr::new(":.:./bin:bin:../tools:C:foo:/usr/bin:/usr/local/bin");
            let sanitized = sanitize_path_env_value(raw);
            let entries: Vec<PathBuf> = std::env::split_paths(&sanitized).collect();
            assert_eq!(
                entries,
                vec![PathBuf::from("/usr/bin"), PathBuf::from("/usr/local/bin")]
            );
        }

        assert!(sanitize_path_env_value(OsStr::new("")).is_empty());
        assert!(sanitize_path_env_value(OsStr::new(".")).is_empty());
    }

    #[test]
    fn resolve_user_home_dir_rejects_empty_and_whitespace() {
        assert_eq!(resolve_user_home_dir(None, None), None);
        assert_eq!(
            resolve_user_home_dir(Some(OsStr::new("")), Some(OsStr::new("   \t "))),
            None
        );

        #[cfg(windows)]
        {
            assert_eq!(
                resolve_user_home_dir(
                    Some(OsStr::new(r"C:\Users\alice")),
                    Some(OsStr::new(r"C:\Users\fallback"))
                ),
                Some(PathBuf::from(r"C:\Users\alice"))
            );
            assert_eq!(
                resolve_user_home_dir(
                    Some(OsStr::new("   ")),
                    Some(OsStr::new(r"C:\Users\fallback"))
                ),
                Some(PathBuf::from(r"C:\Users\fallback"))
            );
        }

        #[cfg(not(windows))]
        {
            assert_eq!(
                resolve_user_home_dir(
                    Some(OsStr::new("/ignored/userprofile")),
                    Some(OsStr::new("/home/alice"))
                ),
                Some(PathBuf::from("/home/alice"))
            );
            assert_eq!(
                resolve_user_home_dir(Some(OsStr::new("/ignored/userprofile")), None),
                None
            );
        }
    }

    #[test]
    fn create_unique_private_dir_is_atomic_and_rejects_collisions_and_invalid_inputs() {
        let root = TestDir::new("atomic_dir");

        let created = create_unique_private_dir(&root.path, "elfin-sbx", "0123abcd").unwrap();
        assert_eq!(created, root.path.join("elfin-sbx-0123abcd"));
        assert!(created.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // Pre-existing directory fails atomically with AlreadyExists.
        let dup_err = create_unique_private_dir(&root.path, "elfin-sbx", "0123abcd").unwrap_err();
        assert_eq!(dup_err.kind(), ErrorKind::AlreadyExists);

        // Pre-existing file at target path also fails with AlreadyExists.
        let file_blocker = root.path.join("elfin-sbx-deadbeef");
        fs::write(&file_blocker, b"planted").unwrap();
        let file_err = create_unique_private_dir(&root.path, "elfin-sbx", "deadbeef").unwrap_err();
        assert_eq!(file_err.kind(), ErrorKind::AlreadyExists);

        // Pre-existing symlink at target path fails atomically with AlreadyExists without
        // following the link.
        let outside_target = root.path.join("outside_target");
        fs::create_dir(&outside_target).unwrap();
        let symlink_blocker = root.path.join("elfin-sbx-feedface");
        #[cfg(unix)]
        let symlink_res = std::os::unix::fs::symlink(&outside_target, &symlink_blocker);
        #[cfg(windows)]
        let symlink_res = std::os::windows::fs::symlink_dir(&outside_target, &symlink_blocker);
        if symlink_res.is_ok() {
            let link_err =
                create_unique_private_dir(&root.path, "elfin-sbx", "feedface").unwrap_err();
            assert_eq!(link_err.kind(), ErrorKind::AlreadyExists);
        }

        // Non-existent parent fails with NotFound (non-recursive).
        let missing_parent = root.path.join("does-not-exist");
        let nf_err =
            create_unique_private_dir(&missing_parent, "elfin-sbx", "cafebabe").unwrap_err();
        assert_eq!(nf_err.kind(), ErrorKind::NotFound);

        // Invalid prefix / hex fail with InvalidInput.
        for bad_prefix in ["", ".", "..", "a/b", r"a\b", "a\0b"] {
            let err = create_unique_private_dir(&root.path, bad_prefix, "abcdef01").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        for bad_hex in ["", "xyz", "../aa", "1234 5678"] {
            let err = create_unique_private_dir(&root.path, "elfin-sbx", bad_hex).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn create_unique_private_dir_with_rng_retries_only_already_exists_up_to_limit() {
        let root = TestDir::new("rng_retry");
        fs::create_dir(root.path.join("pfx-0001")).unwrap();
        fs::create_dir(root.path.join("pfx-0002")).unwrap();

        // Retries collisions and succeeds on 3rd attempt.
        let mut attempts = 0usize;
        let candidates = ["0001", "0002", "0003"];
        let dir = create_unique_private_dir_with_rng(&root.path, "pfx", || {
            let hex = candidates[attempts].to_string();
            attempts += 1;
            Ok(hex)
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(dir, root.path.join("pfx-0003"));

        // Exhausts after MAX_UNIQUE_PRIVATE_DIR_RETRIES (8) collisions.
        let mut exhaust_calls = 0usize;
        let err = create_unique_private_dir_with_rng(&root.path, "pfx", || {
            exhaust_calls += 1;
            Ok("0001".to_string())
        })
        .unwrap_err();
        assert_eq!(exhaust_calls, MAX_UNIQUE_PRIVATE_DIR_RETRIES);
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);

        // Does NOT retry on non-AlreadyExists errors (missing parent).
        let mut nf_calls = 0usize;
        let err = create_unique_private_dir_with_rng(&root.path.join("nope"), "pfx", || {
            nf_calls += 1;
            Ok("abcd".to_string())
        })
        .unwrap_err();
        assert_eq!(nf_calls, 1);
        assert_eq!(err.kind(), ErrorKind::NotFound);

        // Does NOT retry on RNG failure.
        let mut rng_calls = 0usize;
        let err = create_unique_private_dir_with_rng(&root.path, "pfx", || {
            rng_calls += 1;
            Err(io::Error::other("rng unavailable"))
        })
        .unwrap_err();
        assert_eq!(rng_calls, 1);
        assert_eq!(err.kind(), ErrorKind::Other);
    }
}
