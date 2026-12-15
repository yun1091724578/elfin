//! Session-private read-only runtime snapshots. Never change an installation DACL.
//! Never expose a large distribution root, package store or site-packages tree.
use super::windows_acl::ensure_allow_ace;
use super::{
    policy::{is_reparse_or_symlink, is_sensitive_or_home_secret, ToolchainDiscovery},
    windows_acl::{self, TOOLCHAIN_RX_MASK},
};
use elfin_fs::{strip_verbatim_prefix, user_home_dir};
use elfin_ir::SensitivePathPolicy;
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
use std::{io, process::Command, sync::OnceLock};
use windows_sys::Win32::Security::PSID;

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
}
impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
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

fn stage_git(
    cmd: &Path,
    snap: &mut Snapshot,
    policy: &SensitivePathPolicy,
    remaining: &mut u64,
) -> io::Result<()> {
    let Some(prefix) = cmd.parent() else {
        return Ok(());
    };
    for arch in ["ucrt64", "mingw64"] {
        let root = prefix.join(arch);
        let bin = root.join("bin");
        if !plain(&root, true) || !plain(&bin, true) || !plain(&bin.join("git.exe"), false) {
            continue;
        }
        let out = snap.root.join("git");
        fs::create_dir(&out)?;
        for name in [
            "git.exe",
            "libiconv-2.dll",
            "libpcre2-8-0.dll",
            "libintl-8.dll",
            "libz-1.dll",
            "zlib1.dll",
        ] {
            let item = bin.join(name);
            if plain(&item, false) {
                copy_module(&item, &out.join(name), &root, policy, remaining)?;
            }
        }
        snap.aliases
            .push((cmd.join("git.exe"), out.join("git.exe")));
        break;
    }
    Ok(())
}

fn copy_module(
    from: &Path,
    to: &Path,
    root: &Path,
    policy: &SensitivePathPolicy,
    remaining: &mut u64,
) -> io::Result<()> {
    use std::io::{Read, Write};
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
        || info.len() > MAX_FILE.min(*remaining)
    {
        return Err(io::Error::other("runtime component rejected"));
    }
    let mut bytes = Vec::with_capacity(info.len() as usize);
    file.take(info.len() + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != info.len() {
        return Err(io::Error::other("runtime component changed"));
    }
    *remaining -= info.len();
    let mut dst = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(to)?;
    dst.write_all(&bytes)
}

pub(super) struct Runtime<'a> {
    pub(super) sid: PSID,
    pub(super) workspace: &'a Path,
    pub(super) policy: &'a SensitivePathPolicy,
    pub(super) roots: &'a [PathBuf],
    pub(super) deny: &'a [String],
    pub(super) worker: &'a OnceLock<PathBuf>,
    pub(super) snapshots: &'a OnceLock<Option<Snapshot>>,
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

    fn stage(&self) -> io::Result<Option<Snapshot>> {
        let roots = roots(self.workspace, self.roots, self.deny, self.policy);
        let git = self.roots.iter().find(|p| {
            git_shim(p)
                && !self.workspace.starts_with(p)
                && p.parent().is_some_and(|parent| {
                    parent != self.workspace && !parent.starts_with(self.workspace)
                })
        });
        if roots.is_empty() && self.worker.get().is_none() && git.is_none() {
            return Ok(None);
        }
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
        let mut snap = Snapshot {
            root: strip_verbatim_prefix(&root),
            aliases: Vec::new(),
        };
        let mut count = 0;
        let mut remaining = MAX_BYTES;
        if let Some(cmd) = git {
            if stage_git(cmd, &mut snap, self.policy, &mut remaining).is_err() {
                let dir = snap.root.join("git");
                if dir.exists() {
                    fs::remove_dir_all(dir)?;
                }
            }
        }
        for (idx, src) in roots.iter().take(8).enumerate() {
            let mut files = bootstrap(src, self.policy);
            if files.is_empty() {
                continue;
            }
            files.extend(stdlib(src, self.policy));
            if count + files.len() > MAX_RUNTIME_ENTRIES {
                break;
            }
            count += files.len();
            let dest = snap.root.join(idx.to_string());
            fs::create_dir(&dest)?;
            let mut ok = true;
            for file in files {
                let rel = file.strip_prefix(src).map_err(io::Error::other)?;
                let target = dest.join(rel);
                if file.is_dir() {
                    fs::create_dir(&target)?;
                    continue;
                }
                if copy_module(&file, &target, src, self.policy, &mut remaining).is_err() {
                    ok = false;
                    break;
                }
            }
            if ok {
                snap.aliases
                    .push((src.join("python.exe"), dest.join("python.exe")));
            } else {
                fs::remove_dir_all(&dest)?;
            }
        }
        if let Some(worker) = self.worker.get() {
            // Even a file-only grant can refresh unrelated inherited ACEs.
            // Launch an immutable copy of the selected tool, never its siblings.
            let dst = snap.root.join(elfin_tools::WORKER_BINARY_NAME);
            fs::copy(worker, &dst)?;
        } else if snap.aliases.is_empty() {
            return Ok(None);
        }
        // Grant only after successful assembly. The installation is never a target.
        ensure_allow_ace(
            &snap.root,
            self.sid,
            TOOLCHAIN_RX_MASK,
            windows_acl::DIR_INHERIT_FLAGS,
        )?;
        Ok(Some(snap))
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
        let worker = self
            .worker
            .get()
            .is_some_and(|p| super::policy::paths_equal(&exe, p));
        if !worker
            && !matches!(name.as_str(), "python.exe" | "git.exe")
            && !(matches!(name.as_str(), "cmd.exe" | "powershell.exe" | "pwsh.exe")
                && cmd.get_args().any(|a| {
                    let line = a.to_string_lossy().to_ascii_lowercase();
                    line.contains("python") || line.contains("git")
                }))
        {
            return exe;
        }
        let Some(snap) = self.snapshots.get_or_init(|| self.stage().ok().flatten()) else {
            return exe;
        };
        if worker {
            if let Ok(data) = serde_json::to_string(&snap.aliases) {
                env.push(("ELFIN_WORKER_RUNTIME_PATHS".into(), data.into()));
            }
        }
        // Preserve the resolution order. An explicitly spelled absolute path
        // is only remapped when it names that exact discovered interpreter.
        if let Some((_, path)) = env.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("PATH")) {
            let mut paths = Vec::new();
            for p in std::env::split_paths(path) {
                if let Some((_, staged)) = snap.aliases.iter().find(|(orig, _)| {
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
        if worker {
            return snap.root.join(elfin_tools::WORKER_BINARY_NAME);
        }
        snap.aliases
            .iter()
            .find(|(orig, _)| super::policy::paths_equal(orig, &exe))
            .map(|(_, alias)| alias.clone())
            .unwrap_or(exe)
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
}
