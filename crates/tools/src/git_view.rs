//! Minimal Git view for Windows AppContainer checks. The live local config,
//! hooks, credentials and mutable refs are never imported. Git itself reads
//! objects and the optional original index under the existing OS policy.
use crate::{config::is_git_oid, sandbox::WorkspaceSandbox};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

// Only validate names and attributes here. Reads must use a sandboxed token.
pub(crate) fn source(ws: &WorkspaceSandbox, relative: &str) -> io::Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    if !matches!(relative, ".git/HEAD" | ".git/index" | ".git/objects")
        && !relative.starts_with(".git/refs/heads/")
    {
        return Err(io::Error::other("unexpected metadata selector"));
    }
    let mut actual = ws.root().to_owned();
    for part in relative.split('/') {
        if part.is_empty()
            || matches!(part, "." | "..")
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || elfin_ir::is_windows_reserved_device_name(part)
        {
            return Err(io::Error::other("invalid metadata component"));
        }
        actual.push(part);
        let rel = actual.strip_prefix(ws.root()).map_err(io::Error::other)?;
        if ws
            .sensitive_policy()
            .explicitly_denied(&rel.to_string_lossy())
            || ws
                .sensitive_policy()
                .explicitly_denied(&actual.to_string_lossy())
            || fs::symlink_metadata(&actual)?.file_attributes() & 0x400 != 0
        {
            return Err(io::Error::other("denied or redirected metadata"));
        }
    }
    if elfin_fs::strip_verbatim_prefix(&crate::sandbox::canonicalize(&actual)?)
        != elfin_fs::strip_verbatim_prefix(&actual)
    {
        return Err(io::Error::other("unexpected Git metadata root"));
    }
    Ok(actual)
}

// An AppContainer may virtualize GetTempPath to its own AC\Temp.
// Use the OS private TEMP of the staged worker, never a request path.
pub(crate) fn worker_parent() -> Option<PathBuf> {
    std::env::var_os("ELFIN_WORKER_RUNTIME_PATHS")?;
    let exe = elfin_fs::strip_verbatim_prefix(&std::env::current_exe().ok()?);
    if exe.file_name()? != crate::config::WORKER_BINARY_NAME
        || !exe
            .parent()?
            .file_name()?
            .to_str()?
            .starts_with("elfin-rt-win-")
    {
        return None;
    }
    Some(std::env::temp_dir())
}

pub(crate) fn read_in_worker(path: &Path) -> io::Result<String> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
    if worker_parent().is_none() {
        return Err(io::Error::other("missing isolated verification context"));
    }
    let mut value = String::new();
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?
        .take(1025)
        .read_to_string(&mut value)?;
    if value.len() > 1024 || value.lines().count() != 1 {
        return Err(io::Error::other("invalid Git reference"));
    }
    Ok(value.trim_end().to_owned())
}

pub(crate) fn branch(head: &str) -> io::Result<Option<&str>> {
    if is_git_oid(head) {
        return Ok(None);
    }
    let Some(reference) = head.strip_prefix("ref: refs/heads/") else {
        return Err(io::Error::other("invalid Git HEAD"));
    };
    if reference.split('/').any(|s| {
        s.is_empty()
            || s.starts_with('.')
            || s.ends_with('.')
            || !s
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    }) {
        return Err(io::Error::other("unsupported branch reference"));
    }
    Ok(Some(reference))
}

/// The destination is a newly created, private, empty directory. Use a
/// detached HEAD for a baseline. For status, copy only the current ref.
pub(crate) fn init(
    ws: &WorkspaceSandbox,
    dest: &Path,
    head: &str,
    value: Option<&str>,
) -> io::Result<()> {
    let objects = source(ws, ".git/objects")?;
    if !objects.is_dir() || objects.to_string_lossy().contains(['\n', '\r']) {
        return Err(io::Error::other("invalid object store"));
    }
    let git = dest.join(".git");
    fs::create_dir(&git)?;
    fs::create_dir(git.join("refs"))?;
    fs::create_dir_all(git.join("objects/info"))?;
    let path = elfin_fs::strip_verbatim_prefix(&objects);
    let name = path
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 Git object path"))?;
    fs::write(
        git.join("objects/info/alternates"),
        format!("{}\n", name.replace('\\', "/")),
    )?;
    if let Some(reference) = branch(head)? {
        let rel = format!(".git/refs/heads/{reference}");
        let value = value.ok_or_else(|| io::Error::other("missing branch ID"))?;
        if !is_git_oid(value) {
            return Err(io::Error::other("invalid branch ID"));
        }
        let target = dest.join(rel);
        fs::create_dir_all(
            target
                .parent()
                .ok_or_else(|| io::Error::other("missing ref parent"))?,
        )?;
        fs::write(target, format!("{value}\n"))?;
    }
    fs::write(git.join("HEAD"), format!("{head}\n"))
}

pub(crate) fn status_view(
    ws: &WorkspaceSandbox,
    parent: &Path,
    head: &str,
    reference: Option<&str>,
) -> io::Result<(tempfile::TempDir, PathBuf)> {
    let index = source(ws, ".git/index")?;
    let dir = tempfile::Builder::new()
        .prefix("elfin-check-")
        .tempdir_in(parent)?;
    init(ws, dir.path(), head, reference)?;
    Ok((dir, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_only_local_branch_names_or_detached_commits() {
        assert_eq!(
            branch("ref: refs/heads/topic/sub_2").unwrap(),
            Some("topic/sub_2")
        );
        assert_eq!(branch(&"a".repeat(40)).unwrap(), None);
        for value in [
            "ref: refs/tags/release",
            "ref: refs/heads/../../config",
            "ref: refs/heads/a&b",
            "ref: refs/heads/a/../b",
            "ref: refs/heads/a:stream",
            "ref: refs/heads/a\nb",
            "ref: refs/heads/",
        ] {
            assert!(branch(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn internal_metadata_access_respects_explicit_denials_and_file_tool_policy() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".git/refs/heads")).unwrap();
        for file in ["HEAD", "refs/heads/topic", "config", "index"] {
            fs::write(dir.path().join(".git").join(file), b"example").unwrap();
        }
        let ws = WorkspaceSandbox::new(dir.path()).unwrap();
        assert!(ws.resolve_existing_for_read(".git/HEAD").is_err());
        assert!(source(&ws, ".git/HEAD").is_ok());
        assert!(source(&ws, ".git/config").is_err());
        assert!(source(&ws, ".git/refs/heads/../../config").is_err());
        let ws = ws.with_extra_deny_paths(vec![".git/head".into(), ".git/refs/*".into()]);
        assert!(source(&ws, ".git/HEAD").is_err());
        assert!(source(&ws, ".git/refs/heads/topic").is_err());
        assert!(source(&ws, ".git/index").is_ok());
    }
}
