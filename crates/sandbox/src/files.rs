//! Bounded reads and host publication for an exclusively leased tree.
use elfin_tools::remote::wire::sha256_reader_hex;
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(super) const LIMIT: usize = 8 * 1024 * 1024;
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
        let lower = part.to_ascii_lowercase();
        let stem = lower.split('.').next().unwrap_or_default().trim_end();
        if part.is_empty()
            || part.ends_with([' ', '.'])
            || part.contains(['\\', ':', '~'])
            || part.chars().any(char::is_control)
            || matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$")
            || stem
                .strip_prefix("com")
                .or_else(|| stem.strip_prefix("lpt"))
                .is_some_and(|n| {
                    matches!(
                        n,
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            || matches!(
                lower.as_str(),
                ".git" | ".ssh" | ".aws" | ".gnupg" | ".env" | ".netrc"
            )
            || lower.starts_with(".env.")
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

/// Publish host metadata only after a complete, synced write. The workspace lease
/// serializes writers. A terminated process may leave its private stage behind.
pub(super) fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = path.with_file_name(format!(".host-{}-{nonce}", std::process::id()));
    create(&tmp, data)?;
    let result = fs::rename(&tmp, path);
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// Serialize cooperating publishers across different sandboxes of the same user.
/// Keep the lock file in place so competing open handles always refer to the same file.
pub(super) fn project_guard(project: &Path) -> io::Result<fs::File> {
    let locks = std::env::home_dir()
        .ok_or_else(|| reject("missing user home for project lock"))?
        .join(".elfin")
        .join("locks");
    fs::create_dir_all(&locks)?;
    let key = digest(project.as_os_str().as_encoded_bytes())?;
    let guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join(format!("publish-{key}.lock")))?;
    guard
        .try_lock()
        .map_err(|e| io::Error::other(format!("project publication lock unavailable: {e}")))?;
    Ok(guard)
}

/// Stage replacement next to the destination. Never truncate a concurrent edit in place.
pub(super) fn publish(path: &Path, expected: Option<&[u8]>, next: Option<&[u8]>) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".elfin-stage-{}", std::process::id()));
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
        return fs::remove_file(path);
    };
    if expected.is_none() {
        return create(path, bytes);
    }
    let permissions = path.metadata()?.permissions();
    create(tmp, bytes)?;
    let result = (|| {
        fs::set_permissions(tmp, permissions)?;
        verify()?;
        fs::rename(tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_are_portable_and_confined() {
        for bad in [
            "../outside",
            "a/./file",
            "/abs",
            "a//b",
            "C:/tmp",
            "a:b",
            r"a\..\b",
            "x/CON.txt",
            ".env.local",
            "a/.git/config",
            "a/b.",
        ] {
            assert!(relative(bad).is_err(), "{bad}");
        }
        relative("src/中文.rs").unwrap();
    }
}
