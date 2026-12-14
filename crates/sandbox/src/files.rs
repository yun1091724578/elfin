//! Bounded reads and host publication for an exclusively leased tree.
use elfin_fs::{
    atomic_rename, atomic_write_bytes, create_private_dir_all, open_private_create_new,
    strip_verbatim_prefix, sync_parent_dir, AtomicWriteOptions, FileLockGuard,
};
use elfin_ir::path_policy::{
    has_ntfs_ads_colon, is_windows_reserved_device_name, SensitivePathPolicy,
};
use elfin_tools::remote::wire::sha256_reader_hex;
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) const LIMIT: usize = 8 * 1024 * 1024;
static PUBLISH_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn reject(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}
pub(super) fn digest(bytes: &[u8]) -> io::Result<String> {
    sha256_reader_hex(bytes)
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

pub(super) fn relative(name: &str) -> io::Result<()> {
    for part in name.split('/') {
        let is_drive_prefix = part.len() == 2
            && part.as_bytes()[0].is_ascii_alphabetic()
            && part.as_bytes()[1] == b':';
        if part.is_empty()
            || part.ends_with([' ', '.'])
            || part.contains(['\\', '~'])
            || is_drive_prefix
            || has_ntfs_ads_colon(part)
            || part.chars().any(char::is_control)
            || is_windows_reserved_device_name(part)
            || SensitivePathPolicy::is_sensitive_component(part)
        {
            return Err(reject(
                "unsafe path, use a relative file path with / separators",
            ));
        }
    }
    Ok(())
}

/// Check each ancestor before following it. Only the sandbox side may create parents.
pub(super) fn resolve(root: &Path, name: &str, create: bool) -> io::Result<PathBuf> {
    relative(name)?;
    let mut path = root.to_owned();
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        if parts.peek().is_none() {
            break;
        }
        match path.symlink_metadata() {
            Ok(m) if m.is_dir() && !linked(&m) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => fs::create_dir(&path)?,
            _ => return Err(reject("missing or linked parent directory")),
        }
    }
    Ok(path)
}

/// Read a file inside the sandbox workspace, treating a deleted ancestor directory as a deleted
/// file (`Ok(None)`) while still failing closed on symlinks/reparse points or non-directory parents.
pub(super) fn read_sandbox_file(root: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    relative(name)?;
    let mut path = root.to_owned();
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        if parts.peek().is_none() {
            break;
        }
        match path.symlink_metadata() {
            Ok(m) if m.is_dir() && !linked(&m) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            _ => return Err(reject("missing or linked parent directory")),
        }
    }
    read(&path)
}

pub(super) fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if !m.is_file() || linked(&m) => {
            return Err(reject("expected unlinked regular file"))
        }
        Err(e) => return Err(e),
        _ => (),
    }
    let mut out = Vec::new();
    corin_sandbox::open_single_link(path)?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut out)?;
    if out.len() > LIMIT {
        return Err(reject("sandbox file exceeds 8 MiB"));
    }
    Ok(Some(out))
}
pub(super) fn required(path: &Path) -> io::Result<Vec<u8>> {
    read(path)?.ok_or_else(|| reject("missing sandbox state"))
}

pub(super) fn create(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create_new(path)?;
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Create a brand-new host metadata or staging file exclusively with owner-only `0o600`
/// permissions on Unix and durable `sync_all`.
pub(super) fn create_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = open_private_create_new(path)?;
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Publish host metadata only after a complete, synced write with private (`0o600` on Unix)
/// permissions and Windows-resilient atomic replacement.
pub(super) fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_bytes(path, data, AtomicWriteOptions::durable())
}

/// Serialize cooperating publishers across different sandboxes of the same user.
/// Uses `elfin_fs::FileLockGuard` with owner-only `0o700`/`0o600` permissions on Unix and
/// verbatim-prefix-normalized project keys so Windows `\\?\C:\...` and `C:\...` share one lock.
pub(super) fn project_guard(project: &Path) -> io::Result<FileLockGuard> {
    let locks = std::env::home_dir()
        .ok_or_else(|| reject("missing user home for project lock"))?
        .join(".elfin")
        .join("locks");
    create_private_dir_all(&locks)?;
    let normalized = strip_verbatim_prefix(project);
    let key = digest(normalized.as_os_str().as_encoded_bytes())?;
    let lock_path = locks.join(format!("publish-{key}.lock"));
    FileLockGuard::try_acquire(&lock_path)?
        .ok_or_else(|| io::Error::other("project publication lock unavailable"))
}

/// Stage replacement next to the destination using a process+sequence unique private temp file
/// so concurrent threads in the same process never collide on `.elfin-stage-{pid}`.
pub(super) fn publish(path: &Path, expected: Option<&[u8]>, next: Option<&[u8]>) -> io::Result<()> {
    let seq = PUBLISH_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".elfin-stage-{}-{seq}", std::process::id()));
    publish_staged(path, expected, next, &tmp)
}

pub(super) fn publish_staged(
    path: &Path,
    expected: Option<&[u8]>,
    next: Option<&[u8]>,
    tmp: &Path,
) -> io::Result<()> {
    let verify = || {
        if read(path)?.as_deref() != expected {
            return Err(reject("project changed, refusing to overwrite"));
        }
        Ok(())
    };
    verify()?;
    if expected.is_some() && path.metadata()?.permissions().readonly() {
        return Err(reject("read-only project file"));
    }
    let Some(bytes) = next else {
        fs::remove_file(path)?;
        let _ = sync_parent_dir(path);
        return Ok(());
    };
    if expected.is_none() {
        create(path, bytes)?;
        let _ = sync_parent_dir(path);
        return Ok(());
    }
    let permissions = path.metadata()?.permissions();
    create_private(tmp, bytes)?;
    let result = (|| {
        fs::set_permissions(tmp, permissions)?;
        verify()?;
        atomic_rename(tmp, path)?;
        let _ = sync_parent_dir(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn paths_are_portable_and_confined() {
        for bad in [
            "../outside",
            "a/./file",
            "/abs",
            "a//b",
            "C:/tmp",
            "a:b",
            "file.txt::$DATA",
            r"a\..\b",
            "x/CON.txt",
            "x/CON .txt",
            "x/COM\u{00B2}.rs",
            ".env.local",
            ".env.",
            "a/.git/config",
            "a/.git./config",
            "a/b.",
        ] {
            assert!(relative(bad).is_err(), "{bad}");
        }
        relative("src/中文.rs").unwrap();
    }

    #[test]
    fn concurrent_publish_in_same_dir_never_collides_on_stage_file() {
        let dir = std::env::temp_dir().join(format!(
            "elfin_sandbox_stage_race_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        create_private_dir_all(&dir).unwrap();
        let count = 8usize;
        let barrier = Arc::new(Barrier::new(count));
        let mut handles = Vec::new();
        for i in 0..count {
            let file_path = dir.join(format!("file_{i}.txt"));
            fs::write(&file_path, format!("old-{i}")).unwrap();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let old = format!("old-{i}");
                let new = format!("new-{i}");
                publish(&file_path, Some(old.as_bytes()), Some(new.as_bytes())).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        for i in 0..count {
            assert_eq!(
                fs::read_to_string(dir.join(format!("file_{i}.txt"))).unwrap(),
                format!("new-{i}")
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
