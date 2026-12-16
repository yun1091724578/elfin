//! Session-private read-only runtime snapshots. Never change an installation DACL.
//! Never expose a large distribution root, package store or site-packages tree.
use super::windows_acl::ensure_allow_ace;
use super::{
    policy::{is_reparse_or_symlink, is_sensitive_or_home_secret, ToolchainDiscovery},
    windows_acl::{self, TOOLCHAIN_RX_MASK},
};
use corin::core::sync::Mutex as SyncMutex;
use elfin_fs::{strip_verbatim_prefix, user_home_dir};
use elfin_ir::SensitivePathPolicy;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
use std::{io, process::Command, sync::OnceLock};
use windows_sys::Win32::Security::PSID;

#[path = "windows_rust.rs"]
mod rust;

const MAX_RUNTIME_ENTRIES: usize = 1024;
const MAX_BYTES: u64 = 96 * 1024 * 1024;
const MAX_FILE: u64 = 20 * 1024 * 1024;

fn plain(p: &Path, dir: bool) -> bool {
    fs::symlink_metadata(p)
        .is_ok_and(|m| !is_reparse_or_symlink(&m) && if dir { m.is_dir() } else { m.is_file() })
}

fn python_dll(name: &str) -> bool {
    name.strip_prefix("python3")
        .and_then(|s| s.strip_suffix(".dll"))
        .is_some_and(|s| s.len() <= 2 && s.bytes().all(|b| b.is_ascii_digit()))
}

fn allowed(p: &Path, policy: &SensitivePathPolicy, dir: bool) -> bool {
    plain(p, dir)
        && !is_sensitive_or_home_secret(p, None, policy)
        && (dir || fs::File::open(p).is_ok_and(|f| windows_acl::single_link_file(&f)))
}

// Only standard library modules needed for startup, normal imports and unit
// testing. Local customizations, third party packages and data files are excluded.
// Deliberately finite. In particular, don't glob package directories for
// arbitrary files or custom codecs. The rest of the installation stays private.
const MODULES:&str = "abc argparse ast base64 bdb bisect calendar cmd code codecs codeop contextlib copy copyreg csv dataclasses datetime decimal difflib dis doctest enum fnmatch fractions functools genericpath gettext glob gzip hashlib heapq hmac inspect io ipaddress keyword linecache locale lzma mimetypes ntpath numbers opcode operator os pathlib pdb pickle pkgutil platform plistlib posixpath pprint queue quopri random reprlib runpy selectors shutil signal site socket sre_compile sre_constants sre_parse stat string stringprep struct subprocess sysconfig tempfile textwrap threading timeit token tokenize traceback tracemalloc types typing warnings weakref zipfile zipimport zlib __future__ _collections_abc _colorize _compat_pickle _compression _opcode_metadata _py_abc _pydatetime _pydecimal _sitebuiltins _strptime _threading_local _weakrefset";
const PACKAGES:&[(&str,&str)] = &[
    ("collections","abc"),
    ("encodings","aliases ascii gbk gb18030 latin_1 mbcs utf_8 utf_8_sig utf_16 utf_16_le utf_16_be utf_32 unicode_escape raw_unicode_escape"),
    ("importlib","_abc _bootstrap _bootstrap_external abc machinery util"),
    ("json","decoder encoder scanner tool"),
    ("logging","config handlers"),
    ("pathlib","_abc _local _os"),
    ("re","_casefix _compiler _constants _parser"),
    ("unittest","__main__ async_case case loader main mock result runner signals suite util"),
    ("urllib","parse"),
    ("zipfile","__main__"),
];
const EXTENSIONS: &str =
    "_bz2 _decimal _hashlib _lzma _queue _socket _uuid _wmi select unicodedata";
fn stdlib(root: &Path, policy: &SensitivePathPolicy) -> Vec<PathBuf> {
    let lib = root.join("Lib");
    if !allowed(&lib, policy, true) {
        return Vec::new();
    }
    let mut out = vec![lib.clone()];
    for name in MODULES.split_ascii_whitespace() {
        let p = lib.join(format!("{name}.py"));
        if allowed(&p, policy, false) {
            out.push(p);
        }
    }
    for (package, modules) in PACKAGES {
        let dir = lib.join(package);
        if !allowed(&dir, policy, true) || !allowed(&dir.join("__init__.py"), policy, false) {
            continue;
        }
        out.push(dir.clone());
        for module in std::iter::once("__init__").chain(modules.split_ascii_whitespace()) {
            let path = dir.join(format!("{module}.py"));
            if allowed(&path, policy, false) {
                out.push(path);
            }
        }
    }
    let dlls = root.join("DLLs");
    if allowed(&dlls, policy, true) {
        out.push(dlls.clone());
        for name in EXTENSIONS.split_ascii_whitespace() {
            let p = dlls.join(format!("{name}.pyd"));
            if allowed(&p, policy, false) {
                out.push(p);
            }
        }
    }
    out
}

fn bootstrap(root: &Path, policy: &SensitivePathPolicy) -> Vec<PathBuf> {
    let exe = root.join("python.exe");
    if !allowed(&exe, policy, false)
        || !allowed(&root.join("Lib"), policy, true)
        || !plain(&root.join("Lib/os.py"), false)
    {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut files = vec![exe];
    for item in entries.take(1024).flatten() {
        let name = item.file_name().to_string_lossy().to_ascii_lowercase();
        if (python_dll(&name)
            || matches!(
                name.as_str(),
                "vcruntime140.dll" | "vcruntime140_1.dll" | "zlib.dll"
            ))
            && allowed(&item.path(), policy, false)
        {
            files.push(item.path());
        }
    }
    files
}

fn roots(
    ws: &Path,
    discovered: &[PathBuf],
    deny: &[String],
    policy: &SensitivePathPolicy,
) -> Vec<PathBuf> {
    let home = user_home_dir();
    let mut roots = discovered.to_vec();
    let mut managed = Vec::new();
    // Only real version directories, never uv aliases (junctions) or its cache.
    if let Some(app) = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        let managed_root = app.join("uv/python");
        if plain(&app.join("uv"), true) && plain(&managed_root, true) {
            if let Ok(entries) = fs::read_dir(managed_root) {
                for path in entries.take(32).flatten().map(|e| e.path()) {
                    if plain(&path, true)
                        && path
                            .file_name()
                            .is_some_and(|s| s.to_string_lossy().starts_with("cpython-"))
                    {
                        managed.push(path);
                    }
                }
            }
        }
    }
    managed.sort();
    roots.extend(ToolchainDiscovery::sanitize_extra_read_dirs(
        ws,
        &managed,
        deny,
        home.as_deref(),
        true,
    ));
    let mut accepted = Vec::new();
    for root in roots {
        if root.starts_with(ws)
            || ws.starts_with(&root)
            || !installation(&root)
            || is_sensitive_or_home_secret(&root, home.as_deref(), policy)
            || accepted.contains(&root)
        {
            continue;
        }
        accepted.push(root);
    }
    accepted
}

pub(super) fn installation(root: &Path) -> bool {
    plain(&root.join("python.exe"), false)
        && plain(&root.join("Lib"), true)
        && plain(&root.join("Lib/os.py"), false)
}

// Nothing in here is writable by the AppContainer, including the parent dir.
// The host uses a fresh, non-workspace sibling of the private writable TEMP.
// Only copy bounded file bytes. NTFS alternate streams and ACLs are not copied.
#[derive(Debug)]
pub(super) struct Snapshot {
    root: PathBuf,
    aliases: Vec<(PathBuf, PathBuf)>,
    persistent: bool,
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
pub(super) struct RuntimeSnapshots {
    git: OnceLock<Option<Snapshot>>,
    rust: OnceLock<Option<Snapshot>>,
    worker: OnceLock<Option<Snapshot>>,
    python: SyncMutex<BTreeMap<PathBuf, Option<Snapshot>>>,
}

// Git for Windows ships a cmd/ launcher. Its sibling native program and
// DLLs can have bundled hardlinks. Account for *every* link by file identity
// before reading. Never follow arbitrary installed executables or DLL names.
pub(super) fn git_shim(root: &Path) -> bool {
    root.file_name()
        .is_some_and(|v| v.eq_ignore_ascii_case("cmd"))
        && plain(&root.join("git.exe"), false)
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

fn copy_module(
    from: &Path,
    to: &Path,
    root: &Path,
    policy: &SensitivePathPolicy,
    remaining: &mut u64,
) -> io::Result<()> {
    copy_bounded(from, to, root, policy, remaining, MAX_FILE)
}

fn copy_bounded(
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

pub(super) struct Runtime<'a> {
    pub(super) sid: PSID,
    pub(super) workspace: &'a Path,
    pub(super) policy: &'a SensitivePathPolicy,
    pub(super) roots: &'a [PathBuf],
    pub(super) deny: &'a [String],
    pub(super) worker: &'a OnceLock<PathBuf>,
    pub(super) stage_shell_runtimes: bool,
    pub(super) snapshots: &'a RuntimeSnapshots,
    pub(super) temp: &'a Path,
}

impl Runtime<'_> {
    // Host-selected worker binary only. Never grant the build output tree.
    pub(super) fn allow_worker(&self, worker: &Path) -> io::Result<()> {
        let exe = strip_verbatim_prefix(&worker.canonicalize()?);
        let Some(parent) = exe.parent() else {
            return Ok(());
        };
        if !exe.is_file()
            || super::policy::is_sensitive_or_home_secret(
                &exe,
                user_home_dir().as_deref(),
                self.policy,
            )
            || ToolchainDiscovery::sanitize_extra_read_dirs(
                self.workspace,
                &[parent.to_owned()],
                self.deny,
                user_home_dir().as_deref(),
                true,
            )
            .is_empty()
        {
            return Ok(());
        }
        let _ = self.worker.set(exe);
        Ok(())
    }

    fn create_snapshot_dir(&self) -> io::Result<Option<Snapshot>> {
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

    fn finalize_snapshot(&self, snap: Snapshot) -> io::Result<Option<Snapshot>> {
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

    fn stage_git_only(&self) -> io::Result<Option<Snapshot>> {
        let Some(cmd) = self.roots.iter().find(|p| {
            git_shim(p)
                && !self.workspace.starts_with(p)
                && p.parent().is_some_and(|parent| {
                    parent != self.workspace && !parent.starts_with(self.workspace)
                })
        }) else {
            return Ok(None);
        };
        let Some(prefix) = cmd.parent() else {
            return Ok(None);
        };
        let Some((arch_root, items)) = ["ucrt64", "mingw64"].into_iter().find_map(|arch| {
            let root = prefix.join(arch);
            let bin = root.join("bin");
            if !plain(&root, true) || !plain(&bin, true) || !plain(&bin.join("git.exe"), false) {
                return None;
            }
            let items: Vec<PathBuf> = [
                "git.exe",
                "libiconv-2.dll",
                "libpcre2-8-0.dll",
                "libintl-8.dll",
                "libz-1.dll",
                "zlib1.dll",
            ]
            .into_iter()
            .map(|name| bin.join(name))
            .filter(|p| plain(p, false))
            .collect();
            Some((root, items))
        }) else {
            return Ok(None);
        };
        let key = fingerprint_files("git", &arch_root, &items);
        self.cached_or_stage(
            "git",
            key.as_deref(),
            |root| vec![(cmd.join("git.exe"), root.join("git/git.exe"))],
            |snap| {
                let mut remaining = MAX_BYTES;
                let out = snap.root.join("git");
                fs::create_dir(&out)?;
                for item in &items {
                    if let Some(name) = item.file_name() {
                        copy_module(
                            item,
                            &out.join(name),
                            &arch_root,
                            self.policy,
                            &mut remaining,
                        )?;
                    }
                }
                Ok(())
            },
        )
    }

    fn stage_python_root(&self, src: &Path) -> io::Result<Option<Snapshot>> {
        let mut files = bootstrap(src, self.policy);
        if files.is_empty() {
            return Ok(None);
        }
        files.extend(stdlib(src, self.policy));
        if files.len() > MAX_RUNTIME_ENTRIES {
            return Ok(None);
        }
        let key = fingerprint_files("python", src, &files);
        self.cached_or_stage(
            "python",
            key.as_deref(),
            |root| vec![(src.join("python.exe"), root.join("py/python.exe"))],
            |snap| {
                let dest = snap.root.join("py");
                fs::create_dir(&dest)?;
                let mut remaining = MAX_BYTES;
                for file in &files {
                    let rel = file.strip_prefix(src).map_err(io::Error::other)?;
                    let target = dest.join(rel);
                    if file.is_dir() {
                        fs::create_dir(&target)?;
                        continue;
                    }
                    copy_module(file, &target, src, self.policy, &mut remaining)?;
                }
                Ok(())
            },
        )
    }

    fn stage_worker_only(&self) -> io::Result<Option<Snapshot>> {
        let Some(worker) = self.worker.get() else {
            return Ok(None);
        };
        let Some(snap) = self.create_snapshot_dir()? else {
            return Ok(None);
        };
        // Even a file-only grant can refresh unrelated inherited ACEs.
        // Launch an immutable copy of the selected tool, never its siblings.
        let dst = snap.root.join(elfin_tools::WORKER_BINARY_NAME);
        fs::copy(worker, &dst)?;
        self.finalize_snapshot(snap)
    }

    fn git_aliases(&self) -> Vec<(PathBuf, PathBuf)> {
        self.snapshots
            .git
            .get_or_init(|| self.stage_git_only().ok().flatten())
            .as_ref()
            .map(|snap| snap.aliases.clone())
            .unwrap_or_default()
    }

    fn python_aliases_for_root(&self, root: &Path) -> Vec<(PathBuf, PathBuf)> {
        let mut guard = self.snapshots.python.lock();
        if let Some(existing) = guard.get(root) {
            return existing
                .as_ref()
                .map(|snap| snap.aliases.clone())
                .unwrap_or_default();
        }
        let staged = self.stage_python_root(root).ok().flatten();
        let aliases = staged
            .as_ref()
            .map(|snap| snap.aliases.clone())
            .unwrap_or_default();
        guard.insert(root.to_path_buf(), staged);
        aliases
    }

    fn select_python_root(
        &self,
        exe: &Path,
        is_direct_python: bool,
        env: &[(OsString, OsString)],
    ) -> Option<PathBuf> {
        let accepted = roots(self.workspace, self.roots, self.deny, self.policy);
        if accepted.is_empty() {
            return None;
        }
        if is_direct_python {
            if let Some(parent) = exe.parent() {
                if let Some(exact) = accepted
                    .iter()
                    .find(|root| super::policy::paths_equal(root, parent))
                {
                    return Some(exact.clone());
                }
            }
            return None;
        }
        if let Some((_, path)) = env.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")) {
            for entry in std::env::split_paths(path) {
                if let Some(found) = accepted
                    .iter()
                    .find(|root| super::policy::paths_equal(root, &entry))
                {
                    return Some(found.clone());
                }
            }
        }
        accepted.into_iter().next()
    }

    pub(super) fn prepare_runtime(
        &self,
        exe: PathBuf,
        cmd: &Command,
        env: &mut Vec<(OsString, OsString)>,
    ) -> PathBuf {
        let name = exe
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let is_worker = self
            .worker
            .get()
            .is_some_and(|p| super::policy::paths_equal(&exe, p));
        let is_direct_python = name == "python.exe";
        let is_direct_git = name == "git.exe";
        let is_shell_wrapper = matches!(name.as_str(), "cmd.exe" | "powershell.exe" | "pwsh.exe");
        let want_rust = if is_worker {
            self.stage_shell_runtimes
        } else {
            rust::is_program(&name)
                || (is_shell_wrapper
                    && cmd.get_args().any(|arg| {
                        let text = arg.to_string_lossy().to_ascii_lowercase();
                        ["cargo", "rustc", "rustfmt", "rustdoc"]
                            .iter()
                            .any(|s| text.contains(s))
                    }))
        };
        let (want_git, want_python) = if is_worker {
            (self.stage_shell_runtimes, self.stage_shell_runtimes)
        } else if is_direct_git {
            (true, false)
        } else if is_direct_python {
            (false, true)
        } else if is_shell_wrapper {
            let mut g = false;
            let mut p = false;
            for arg in cmd.get_args() {
                let line = arg.to_string_lossy().to_ascii_lowercase();
                g |= line.contains("git");
                p |= line.contains("python");
            }
            (g, p)
        } else if want_rust {
            (false, false)
        } else {
            return exe;
        };

        if !is_worker && !want_git && !want_python && !want_rust {
            return exe;
        }

        let mut aliases = Vec::new();
        if want_rust {
            aliases.extend(rust::rust_aliases(self, env));
        }
        if want_git {
            aliases.extend(self.git_aliases());
        }
        if want_python {
            if let Some(py_root) = self.select_python_root(&exe, is_direct_python, env) {
                aliases.extend(self.python_aliases_for_root(&py_root));
            }
        }

        if is_worker {
            let Some(worker_snap) = self
                .snapshots
                .worker
                .get_or_init(|| self.stage_worker_only().ok().flatten())
            else {
                return exe;
            };
            if !aliases.is_empty() {
                if let Ok(data) = serde_json::to_string(&aliases) {
                    env.push(("ELFIN_WORKER_RUNTIME_PATHS".into(), data.into()));
                }
            }
            prepend_alias_dirs_to_path(env, &aliases);
            return worker_snap.root.join(elfin_tools::WORKER_BINARY_NAME);
        }

        if aliases.is_empty() {
            return exe;
        }
        prepend_alias_dirs_to_path(env, &aliases);
        aliases
            .iter()
            .find(|(orig, _)| super::policy::paths_equal(orig, &exe))
            .map(|(_, alias)| alias.clone())
            .unwrap_or(exe)
    }
}

fn prepend_alias_dirs_to_path(env: &mut [(OsString, OsString)], aliases: &[(PathBuf, PathBuf)]) {
    if aliases.is_empty() {
        return;
    }
    // Preserve the resolution order. An explicitly spelled absolute path
    // is only remapped when it names that exact discovered interpreter.
    if let Some((_, path)) = env.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("PATH")) {
        let mut paths = Vec::new();
        for p in std::env::split_paths(path) {
            if let Some((_, staged)) = aliases.iter().find(|(orig, _)| {
                orig.parent()
                    .is_some_and(|d| super::policy::paths_equal(d, &p))
            }) {
                if let Some(dir) = staged.parent() {
                    paths.push(dir.to_owned());
                }
            }
            paths.push(p);
        }
        if let Ok(new) = std::env::join_paths(paths) {
            *path = new;
        }
    }
}

/// The caller holds an internal capability. Revalidate the exact clone and
/// every working directory at launch, including after checkout of links.
pub(super) fn verification_cwd(cmd: &Command, parent: &Path, root: &Path) -> io::Result<PathBuf> {
    let actual = strip_verbatim_prefix(&root.canonicalize()?);
    if !plain(root, true)
        || actual != root
        || actual.parent() != Some(parent)
        || !actual
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("elfin-check-"))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid private verification checkout",
        ));
    }
    super::policy::resolve_sandbox_cwd(cmd, &actual)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_selected_private_checkout_may_be_a_verification_cwd() {
        let dir = std::env::temp_dir().join(format!(
            "elfin-check-test-{}",
            windows_acl::random_hex_128().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let base = strip_verbatim_prefix(&dir.canonicalize().unwrap());
        let clone = base.join("elfin-check-example");
        let other = base.join("other");
        fs::create_dir(&clone).unwrap();
        fs::create_dir(&other).unwrap();
        let mut cmd = Command::new("example");
        cmd.current_dir(&clone);
        assert!(verification_cwd(&cmd, &base, &clone).is_ok());
        assert!(super::super::policy::resolve_sandbox_cwd(&cmd, &other).is_err());
        cmd.current_dir(&other);
        assert!(verification_cwd(&cmd, &base, &clone).is_err());
        assert!(verification_cwd(&cmd, &base, &other).is_err());
        assert!(verification_cwd(&cmd, &other, &clone).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn never_grant_whole_installations_or_arbitrary_libraries() {
        let fixture = std::env::temp_dir().join(format!(
            "elfin-filter-{}",
            windows_acl::random_hex_128().unwrap()
        ));
        let root = fixture.as_path();
        fs::create_dir_all(root.join("Lib/site-packages")).unwrap();
        for item in [
            "python.exe",
            "python313.dll",
            "python-ext.dll",
            "Lib/os.py",
            "Lib/sitecustomize.py",
            "Lib/site-packages/private.py",
            "Lib/secret.py",
        ] {
            fs::write(root.join(item), "fixture").unwrap();
        }
        fs::hard_link(root.join("Lib/secret.py"), root.join("Lib/inspect.py")).unwrap();
        let policy = SensitivePathPolicy::with_extra_deny_paths(Vec::new());
        let mut found = bootstrap(root, &policy);
        found.extend(stdlib(root, &policy));
        assert!(
            found.contains(&root.join("python.exe")) && found.contains(&root.join("python313.dll"))
        );
        for item in [
            "",
            "Lib/site-packages",
            "python-ext.dll",
            "Lib/sitecustomize.py",
            "Lib/secret.py",
            "Lib/inspect.py",
        ] {
            assert!(!found.contains(&root.join(item)), "{item}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_cache_fingerprint_is_deterministic_and_invalidates_on_change() {
        let dir = std::env::temp_dir().join(format!(
            "elfin-rt-fp-{}",
            windows_acl::random_hex_128().unwrap()
        ));
        fs::create_dir_all(dir.join("bin")).unwrap();
        let exe = dir.join("bin/tool.exe");
        let dll = dir.join("bin/runtime.dll");
        fs::write(&exe, b"binary-v1").unwrap();
        fs::write(&dll, b"dll-v1").unwrap();
        let files_a = vec![exe.clone(), dll.clone()];
        let files_b = vec![dll.clone(), exe.clone()];
        let fp1 = fingerprint_files("rust", &dir, &files_a).unwrap();
        let fp2 = fingerprint_files("rust", &dir, &files_b).unwrap();
        assert_eq!(fp1, fp2, "order-independent deterministic fingerprint");
        assert_eq!(fp1.len(), 24);
        fs::write(&exe, b"binary-v2-updated").unwrap();
        let fp3 = fingerprint_files("rust", &dir, &files_a).unwrap();
        assert_ne!(fp1, fp3, "content/size update must invalidate cache key");
        fs::remove_dir_all(&dir).unwrap();
    }
}
