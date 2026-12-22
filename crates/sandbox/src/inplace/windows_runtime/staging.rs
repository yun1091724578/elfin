//! Low-level read-only runtime snapshot staging primitives shared by `windows_runtime` and its
//! toolchain stagers (`rust`, Python, Git). Strictly a leaf submodule under `windows_runtime`.

use crate::inplace::policy::{is_reparse_or_symlink, is_sensitive_or_home_secret};
use crate::inplace::windows_acl::{self, ensure_allow_ace, TOOLCHAIN_RX_MASK};
use corin::core::sync::Mutex as SyncMutex;
use elfin_fs::strip_verbatim_prefix;
use elfin_ir::SensitivePathPolicy;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::Win32::Security::PSID;

pub(super) const MAX_RUNTIME_ENTRIES: usize = 1024;
pub(super) const MAX_BYTES: u64 = 96 * 1024 * 1024;
pub(super) const MAX_FILE: u64 = 20 * 1024 * 1024;

pub(super) fn plain(p: &Path, dir: bool) -> bool {
    fs::symlink_metadata(p)
        .is_ok_and(|m| !is_reparse_or_symlink(&m) && if dir { m.is_dir() } else { m.is_file() })
}

pub(super) fn allowed(p: &Path, policy: &SensitivePathPolicy, dir: bool) -> bool {
    plain(p, dir)
        && !is_sensitive_or_home_secret(p, None, policy)
        && (dir || fs::File::open(p).is_ok_and(|f| windows_acl::single_link_file(&f)))
}

// Nothing in here is writable by the AppContainer, including the parent dir.
// The host uses a fresh, non-workspace sibling of the private writable TEMP.
// Only copy bounded file bytes. NTFS alternate streams and ACLs are not copied.
#[derive(Debug)]
pub(super) struct Snapshot {
    pub(super) root: PathBuf,
    pub(super) aliases: Vec<(PathBuf, PathBuf)>,
    pub(super) persistent: bool,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if !self.persistent {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

pub(super) fn fingerprint_files(kind: &str, src_root: &Path, files: &[PathBuf]) -> Option<String> {
    use std::time::UNIX_EPOCH;
    let mut entries: Vec<(String, u64, u64, u32)> = Vec::with_capacity(files.len());
    for file in files {
        let meta = fs::symlink_metadata(file).ok()?;
        if is_reparse_or_symlink(&meta) {
            return None;
        }
        if meta.is_dir() {
            continue;
        }
        let rel = file.strip_prefix(src_root).ok()?;
        let (secs, nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        entries.push((
            rel.to_string_lossy().to_ascii_lowercase(),
            meta.len(),
            secs,
            nanos,
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut buf = Vec::with_capacity(128 + entries.len() * 48);
    buf.extend_from_slice(b"elfin-rt-cache-v1\0");
    buf.extend_from_slice(kind.as_bytes());
    buf.push(0);
    buf.extend_from_slice(
        strip_verbatim_prefix(src_root)
            .to_string_lossy()
            .to_ascii_lowercase()
            .as_bytes(),
    );
    buf.push(0);
    for (rel, len, secs, nanos) in entries {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&secs.to_le_bytes());
        buf.extend_from_slice(&nanos.to_le_bytes());
    }
    let hex = elfin_fs::sha256_bytes_hex(&buf);
    Some(hex[..24].to_string())
}

/// Independently lazy, per-target runtime snapshots so invoking `git` never copies Python stdlibs
/// and invoking one `python.exe` stages only that single Python installation.
#[derive(Debug, Default)]
pub(in crate::inplace) struct RuntimeSnapshots {
    pub(super) git: OnceLock<Option<Snapshot>>,
    pub(super) rust: OnceLock<Option<Snapshot>>,
    pub(super) worker: OnceLock<Option<Snapshot>>,
    pub(super) python: SyncMutex<BTreeMap<PathBuf, Option<Snapshot>>>,
}

fn bundled_links(file: &fs::File, from: &Path, root: &Path, policy: &SensitivePathPolicy) -> bool {
    let Some((id, n)) = windows_acl::file_identity(file) else {
        return false;
    };
    if n == 1 {
        return true;
    }
    let Some(filename) = from.file_name() else {
        return false;
    };
    if from.parent() != Some(root.join("bin").as_path()) {
        return false;
    }
    let names = if filename.eq_ignore_ascii_case("git.exe") {
        vec![
            root.join("bin/git-upload-pack.exe"),
            root.join("bin/git-receive-pack.exe"),
            root.join("bin/git-upload-archive.exe"),
        ]
    } else if filename.to_string_lossy().ends_with(".dll") {
        vec![root.join("libexec/git-core").join(filename)]
    } else {
        return false;
    };
    let others = names
        .iter()
        .filter(|p| {
            plain(p, false)
                && !is_sensitive_or_home_secret(p, None, policy)
                && fs::File::open(p).is_ok_and(|f| {
                    windows_acl::same_file_path(&f, p, root)
                        && windows_acl::file_identity(&f) == Some((id, n))
                })
        })
        .count();
    n as usize == others + 1
}

pub(super) fn copy_module(
    from: &Path,
    to: &Path,
    root: &Path,
    policy: &SensitivePathPolicy,
    remaining: &mut u64,
) -> io::Result<()> {
    copy_bounded(from, to, root, policy, remaining, MAX_FILE)
}

pub(super) fn copy_bounded(
    from: &Path,
    to: &Path,
    root: &Path,
    policy: &SensitivePathPolicy,
    remaining: &mut u64,
    max_file: u64,
) -> io::Result<()> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(from)?;
    let info = file.metadata()?;
    if !info.is_file()
        || is_reparse_or_symlink(&info)
        || !bundled_links(&file, from, root, policy)
        || !windows_acl::same_file_path(&file, from, root)
        || is_sensitive_or_home_secret(from, None, policy)
        || info.len() > max_file.min(*remaining)
    {
        return Err(io::Error::other("runtime component rejected"));
    }
    let mut dst = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(to)?;
    if io::copy(&mut file.take(info.len() + 1), &mut dst)? != info.len() {
        return Err(io::Error::other("runtime component changed"));
    }
    *remaining -= info.len();
    Ok(())
}

pub(super) struct StagingEnv<'a> {
    pub(super) sid: PSID,
    pub(super) workspace: &'a Path,
    pub(super) policy: &'a SensitivePathPolicy,
    pub(super) deny: &'a [String],
    pub(super) temp: &'a Path,
}

impl StagingEnv<'_> {
    pub(super) fn create_snapshot_dir(&self) -> io::Result<Option<Snapshot>> {
        let base = self
            .temp
            .parent()
            .ok_or_else(|| io::Error::other("missing private temp parent"))?;
        if base.starts_with(self.workspace) {
            return Ok(None);
        }
        let root = elfin_fs::create_unique_private_dir_with_rng(
            base,
            "elfin-rt-win",
            windows_acl::random_hex_128,
        )?;
        Ok(Some(Snapshot {
            root: strip_verbatim_prefix(&root),
            aliases: Vec::new(),
            persistent: false,
        }))
    }

    pub(super) fn finalize_snapshot(&self, snap: Snapshot) -> io::Result<Option<Snapshot>> {
        // Grant only after successful assembly. The installation is never a target.
        ensure_allow_ace(
            &snap.root,
            self.sid,
            TOOLCHAIN_RX_MASK,
            windows_acl::DIR_INHERIT_FLAGS,
        )?;
        Ok(Some(snap))
    }

    /// Reuse an immutable content-keyed read-only runtime snapshot across sessions, or assemble
    /// into a fresh `elfin-rt-win-*` staging dir and publish atomically. Never mutates host
    /// installation DACLs and never leaves half-assembled cache directories behind.
    pub(super) fn cached_or_stage<F, A>(
        &self,
        kind: &str,
        key: Option<&str>,
        build_aliases: A,
        assemble: F,
    ) -> io::Result<Option<Snapshot>>
    where
        F: FnOnce(&mut Snapshot) -> io::Result<()>,
        A: Fn(&Path) -> Vec<(PathBuf, PathBuf)>,
    {
        let base = self
            .temp
            .parent()
            .ok_or_else(|| io::Error::other("missing private temp parent"))?;
        if base.starts_with(self.workspace) {
            return Ok(None);
        }
        let cache_dir = key.and_then(|k| {
            let cache_root = base.join("elfin-rt-cache");
            if !cache_root.exists() && elfin_fs::create_private_dir_all(&cache_root).is_err() {
                return None;
            }
            plain(&cache_root, true)
                .then(|| strip_verbatim_prefix(&cache_root.join(format!("{kind}-{k}"))))
        });
        if let Some(ref target) = cache_dir {
            if plain(target, true) && plain(&target.join(".ready"), false) {
                let aliases = build_aliases(target);
                if !aliases.is_empty() {
                    return self.finalize_snapshot(Snapshot {
                        root: target.clone(),
                        aliases,
                        persistent: true,
                    });
                }
            }
        }
        let Some(mut snap) = self.create_snapshot_dir()? else {
            return Ok(None);
        };
        assemble(&mut snap)?;
        let aliases = build_aliases(&snap.root);
        if aliases.is_empty() {
            return Ok(None);
        }
        if let Some(target) = cache_dir {
            if fs::write(snap.root.join(".ready"), b"1").is_ok() {
                match fs::rename(&snap.root, &target) {
                    Ok(()) => {
                        snap.root = target;
                        snap.aliases = build_aliases(&snap.root);
                        snap.persistent = true;
                        return self.finalize_snapshot(snap);
                    }
                    Err(_) if plain(&target, true) && plain(&target.join(".ready"), false) => {
                        drop(snap);
                        let aliases = build_aliases(&target);
                        if !aliases.is_empty() {
                            return self.finalize_snapshot(Snapshot {
                                root: target,
                                aliases,
                                persistent: true,
                            });
                        }
                        return Ok(None);
                    }
                    Err(_) => {}
                }
            }
        }
        snap.aliases = aliases;
        self.finalize_snapshot(snap)
    }
}
