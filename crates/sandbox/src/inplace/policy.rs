//! Workspace sensitive-path scanning, toolchain discovery, and shared policy helpers for the
//! in-place workspace OS sandbox.

use corin_process::{default_safe_env_allowlist, is_allowed_env_name};
use elfin_fs::{canonical_stays_within_root, is_path_inside_root, strip_verbatim_prefix};
use elfin_ir::{normalize_lexical_path, SensitivePathMatchKind, SensitivePathPolicy};
use elfin_tools::remote::wire::sha256_reader_hex;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const DEFAULT_SCAN_MAX_DEPTH: usize = 12;
const DEFAULT_SCAN_MAX_ENTRIES: usize = 50_000;

/// Heavy build/dependency subtrees skipped during recursive sensitive-path traversal.
const SKIPPED_HEAVY_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    "dist",
    "build",
    "__pycache__",
];

/// Home-directory secret paths that must NEVER be exposed read-only as toolchains or extra roots.
pub const HOME_SECRET_SUBDIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".elfin",
    ".kube",
    ".config/gh",
    ".docker",
];

/// Home-directory secret files blocked explicitly on platforms without `--tmpfs $HOME`.
pub const HOME_SECRET_FILES: &[&str] = &[".netrc", ".docker/config.json"];

/// Whether a discovered sensitive workspace target is a file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SensitiveTargetKind {
    File,
    Directory,
}

/// One concrete sensitive target inside a workspace requiring OS-layer masking or denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveTarget {
    /// Lexical path inside the canonical workspace root.
    pub lexical_path: PathBuf,
    /// Canonicalized target path when it resolves cleanly inside the workspace root.
    pub canonical_path: Option<PathBuf>,
    /// File vs directory kind (used to choose sentinel type / SBPL predicate / ACL inheritance).
    pub kind: SensitiveTargetKind,
    /// True when the entry is a symlink whose target escapes the workspace root.
    pub escapes_workspace: bool,
}

/// Bounded scanner that enumerates sensitive files and directories inside a live workspace.
#[derive(Debug, Clone)]
pub struct SensitivePathScanner {
    policy: SensitivePathPolicy,
    max_depth: usize,
    max_entries: usize,
}

impl SensitivePathScanner {
    pub fn new(extra_deny_paths: &[String]) -> Self {
        Self {
            policy: SensitivePathPolicy::with_extra_deny_paths(extra_deny_paths.to_vec()),
            max_depth: DEFAULT_SCAN_MAX_DEPTH,
            max_entries: DEFAULT_SCAN_MAX_ENTRIES,
        }
    }

    pub fn policy(&self) -> &SensitivePathPolicy {
        &self.policy
    }

    /// Scan `workspace_root` for sensitive files and directories (`.env*` excluding safe templates,
    /// `.git/hooks`, `.git/config`, `.ssh`, `.aws`, `.gnupg`, `.netrc`, and `extra_deny_paths`).
    pub fn scan_workspace(&self, workspace_root: &Path) -> io::Result<Vec<SensitiveTarget>> {
        let canonical_ws = strip_verbatim_prefix(&workspace_root.canonicalize()?);
        if !canonical_ws.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "workspace root is not a directory: {}",
                    canonical_ws.display()
                ),
            ));
        }

        let mut results = Vec::new();
        let mut seen = BTreeSet::new();
        let mut state = WalkState {
            canonical_ws: &canonical_ws,
            visited: 0,
            results: &mut results,
            seen: &mut seen,
        };

        self.scan_git_sensitive_entries(&mut state, &canonical_ws.join(".git"));
        self.walk_dir_inner(&mut state, &canonical_ws, "", 0);

        results.sort_by(|a, b| {
            a.lexical_path
                .cmp(&b.lexical_path)
                .then_with(|| a.kind.cmp(&b.kind))
        });
        Ok(results)
    }

    fn scan_git_sensitive_entries(&self, state: &mut WalkState<'_>, git_dir: &Path) {
        let Ok(meta) = git_dir.symlink_metadata() else {
            return;
        };
        if !meta.is_dir() || is_reparse_or_symlink(&meta) {
            return;
        }
        for (name, default_kind) in [
            ("hooks", SensitiveTargetKind::Directory),
            ("config", SensitiveTargetKind::File),
        ] {
            let candidate = git_dir.join(name);
            if let Ok(entry_meta) = candidate.symlink_metadata() {
                self.record_target(state, candidate, &entry_meta, default_kind);
            }
        }
    }

    fn walk_dir_inner(
        &self,
        state: &mut WalkState<'_>,
        dir: &Path,
        rel_prefix: &str,
        depth: usize,
    ) {
        if depth > self.max_depth || state.visited >= self.max_entries {
            return;
        }
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        for entry_res in read_dir {
            if state.visited >= self.max_entries {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            state.visited += 1;

            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let rel = if rel_prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{rel_prefix}/{name_str}")
            };
            let abs_path = entry.path();
            let Ok(meta) = abs_path.symlink_metadata() else {
                continue;
            };
            let is_link = is_reparse_or_symlink(&meta);
            let is_dir = !is_link && meta.is_dir();

            // Special-case `.git` directories: keep `.git` readable (or RO on Unix) for `git status`
            // unless explicitly denied by `extra_deny_paths`, while always protecting `.git/hooks`
            // and `.git/config`.
            if name_str.eq_ignore_ascii_case(".git") {
                if let Some(hit) = self.policy.check_path(&rel) {
                    if hit.kind == SensitivePathMatchKind::ExtraDeny {
                        let kind = if is_dir {
                            SensitiveTargetKind::Directory
                        } else {
                            SensitiveTargetKind::File
                        };
                        self.record_target(state, abs_path, &meta, kind);
                        continue;
                    }
                }
                if is_dir {
                    self.scan_git_sensitive_entries(state, &abs_path);
                }
                continue;
            }

            if self.policy.is_sensitive(&rel) {
                let kind = if is_dir {
                    SensitiveTargetKind::Directory
                } else {
                    SensitiveTargetKind::File
                };
                self.record_target(state, abs_path, &meta, kind);
                // Do not descend into an already-denied sensitive directory.
                continue;
            }

            if is_dir && !is_skipped_heavy_dir(name_str) {
                self.walk_dir_inner(state, &abs_path, &rel, depth + 1);
            }
        }
    }

    fn record_target(
        &self,
        state: &mut WalkState<'_>,
        lexical_path: PathBuf,
        meta: &fs::Metadata,
        fallback_kind: SensitiveTargetKind,
    ) {
        let norm_lexical = strip_verbatim_prefix(&lexical_path);
        if !state.seen.insert(norm_lexical.clone()) {
            return;
        }
        let is_link = is_reparse_or_symlink(meta);
        let (canonical_path, kind, escapes_workspace) = if is_link {
            match norm_lexical.canonicalize() {
                Ok(canon_raw) => {
                    let canon = strip_verbatim_prefix(&canon_raw);
                    let target_kind = if canon.is_dir() {
                        SensitiveTargetKind::Directory
                    } else {
                        SensitiveTargetKind::File
                    };
                    if canonical_stays_within_root(state.canonical_ws, &canon) {
                        (Some(canon), target_kind, false)
                    } else {
                        (None, target_kind, true)
                    }
                }
                Err(_) => (None, fallback_kind, true),
            }
        } else {
            let kind = if meta.is_dir() {
                SensitiveTargetKind::Directory
            } else {
                SensitiveTargetKind::File
            };
            (Some(norm_lexical.clone()), kind, false)
        };

        state.results.push(SensitiveTarget {
            lexical_path: norm_lexical,
            canonical_path,
            kind,
            escapes_workspace,
        });
    }
}

struct WalkState<'a> {
    canonical_ws: &'a Path,
    visited: usize,
    results: &'a mut Vec<SensitiveTarget>,
    seen: &'a mut BTreeSet<PathBuf>,
}

fn is_skipped_heavy_dir(name: &str) -> bool {
    SKIPPED_HEAVY_DIRS
        .iter()
        .any(|skip| name.eq_ignore_ascii_case(skip))
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// Deterministic 32-hex-character identity derived from the canonical workspace path.
pub fn workspace_identity_hex(canonical_workspace: &Path) -> io::Result<String> {
    let stripped = strip_verbatim_prefix(canonical_workspace);
    let normalized = stripped.to_string_lossy().to_ascii_lowercase();
    let full = sha256_reader_hex(normalized.as_bytes())?;
    Ok(full.chars().take(32).collect())
}

/// Returns `true` if `path` is empty, a filesystem root (`/`), or a Windows drive/UNC root (`C:\`).
pub fn is_drive_or_fs_root(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }
    let stripped = strip_verbatim_prefix(path);
    let mut has_normal = false;
    for comp in stripped.components() {
        if matches!(comp, Component::Normal(_)) {
            has_normal = true;
            break;
        }
    }
    !has_normal
}

/// Case-aware path equality (case-insensitive ASCII on Windows, exact on Unix).
pub fn paths_equal(a: &Path, b: &Path) -> bool {
    let a_s = strip_verbatim_prefix(a);
    let b_s = strip_verbatim_prefix(b);
    if cfg!(windows) {
        normalize_lexical_path(&a_s.to_string_lossy())
            .eq_ignore_ascii_case(&normalize_lexical_path(&b_s.to_string_lossy()))
    } else {
        a_s == b_s
    }
}

/// Returns `true` if `path` equals the user's home/profile root (`$HOME` / `%USERPROFILE%`).
pub fn is_user_home_root(path: &Path, home_dir: Option<&Path>) -> bool {
    let Some(home) = home_dir else {
        return false;
    };
    let canon_home = home
        .canonicalize()
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(home));
    let canon_path = path
        .canonicalize()
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(path));
    paths_equal(&canon_path, &canon_home)
}

/// Returns `true` if `path` falls under Windows system roots (`%SystemRoot%`, `%ProgramFiles%`,
/// `%ProgramFiles(x86)%`) which already grant `ALL APPLICATION PACKAGES` RX.
pub fn is_windows_system_root(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let norm =
        normalize_lexical_path(&strip_verbatim_prefix(path).to_string_lossy()).to_ascii_lowercase();
    for env_key in ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)"] {
        let Some(val) = std::env::var_os(env_key) else {
            continue;
        };
        let root_norm =
            normalize_lexical_path(&strip_verbatim_prefix(Path::new(&val)).to_string_lossy())
                .to_ascii_lowercase();
        if root_norm.is_empty() {
            continue;
        }
        if norm == root_norm || norm.starts_with(&format!("{root_norm}/")) {
            return true;
        }
    }
    false
}

/// Returns `true` if `candidate` matches built-in sensitive components, `extra_deny_paths`, or
/// home-directory secret roots (`.ssh`, `.aws`, `.gnupg`, `.elfin`, `.kube`, `.config/gh`, `.docker`, `.netrc`).
pub fn is_sensitive_or_home_secret(
    candidate: &Path,
    home_dir: Option<&Path>,
    policy: &SensitivePathPolicy,
) -> bool {
    let stripped = strip_verbatim_prefix(candidate);
    let text = stripped.to_string_lossy();
    if policy.is_sensitive(&text) {
        return true;
    }
    for comp in stripped.components() {
        if let Component::Normal(seg) = comp {
            if let Some(s) = seg.to_str() {
                let lower = s.to_ascii_lowercase();
                if lower == ".elfin"
                    || lower == ".kube"
                    || SensitivePathPolicy::is_sensitive_component(s)
                {
                    return true;
                }
            }
        }
    }
    if let Some(home) = home_dir {
        let home_canon = home
            .canonicalize()
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(home));
        for rel in HOME_SECRET_SUBDIRS.iter().chain(HOME_SECRET_FILES.iter()) {
            let secret = home_canon.join(rel);
            if paths_equal(&stripped, &secret) || is_path_inside_root(&secret, &stripped) {
                return true;
            }
        }
    }
    false
}

/// Explicit inputs for [`ToolchainDiscovery::discover_from_inputs`] (enables deterministic testing).
#[derive(Debug, Clone)]
pub struct ToolchainDiscoveryInputs<'a> {
    pub workspace_root: &'a Path,
    pub extra_read_dirs: &'a [PathBuf],
    pub extra_deny_paths: &'a [String],
    pub home_dir: Option<&'a Path>,
    pub path_env: Option<&'a OsStr>,
    pub env_roots: Vec<PathBuf>,
    pub local_app_data: Option<&'a Path>,
    pub app_data: Option<&'a Path>,
    pub skip_windows_system_roots: bool,
}

/// Discovers existing read-only toolchain and cache directories safe to expose to sandboxed builds.
pub struct ToolchainDiscovery;

impl ToolchainDiscovery {
    /// Discover safe read-only toolchain directories from host `PATH`, standard toolchain env vars,
    /// user-profile toolchain conventions, and configured `extra_read_dirs`.
    pub fn discover_default(
        workspace_root: &Path,
        extra_read_dirs: &[PathBuf],
        extra_deny_paths: &[String],
        skip_windows_system_roots: bool,
    ) -> Vec<PathBuf> {
        let home = std::env::home_dir();
        let path_env = std::env::var_os("PATH");
        let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let app_data = std::env::var_os("APPDATA").map(PathBuf::from);
        let env_vars = [
            "CARGO_HOME",
            "RUSTUP_HOME",
            "VIRTUAL_ENV",
            "CONDA_PREFIX",
            "GOPATH",
            "NVM_DIR",
            "FNM_DIR",
            "VOLTA_HOME",
            "PYENV_ROOT",
            "POETRY_HOME",
            "MISE_DATA_DIR",
            "ASDF_DIR",
            "UV_CACHE_DIR",
            "PIP_CACHE_DIR",
        ];
        let env_roots = env_vars
            .iter()
            .filter_map(std::env::var_os)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .collect();

        Self::discover_from_inputs(ToolchainDiscoveryInputs {
            workspace_root,
            extra_read_dirs,
            extra_deny_paths,
            home_dir: home.as_deref(),
            path_env: path_env.as_deref(),
            env_roots,
            local_app_data: local_app_data.as_deref(),
            app_data: app_data.as_deref(),
            skip_windows_system_roots,
        })
    }

    /// Pure-ish discovery over explicit inputs (performs existence/canonicalize checks only on candidates).
    pub fn discover_from_inputs(inputs: ToolchainDiscoveryInputs<'_>) -> Vec<PathBuf> {
        let policy = SensitivePathPolicy::with_extra_deny_paths(inputs.extra_deny_paths.to_vec());
        let ws_canon = inputs
            .workspace_root
            .canonicalize()
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(inputs.workspace_root));

        let mut candidates: Vec<PathBuf> = Vec::new();

        if let Some(raw_path) = inputs.path_env {
            for entry in std::env::split_paths(raw_path) {
                if entry.is_absolute() {
                    candidates.push(entry);
                }
            }
        }
        candidates.extend(inputs.env_roots);

        if let Some(home) = inputs.home_dir {
            for rel in [
                ".cargo",
                ".rustup",
                ".nvm",
                ".fnm",
                ".volta",
                ".pyenv",
                ".poetry",
                ".local/bin",
                ".cache/pip",
                ".cache/uv",
                "go",
                ".mise",
                ".asdf",
            ] {
                candidates.push(home.join(rel));
            }
        }
        if let Some(lad) = inputs.local_app_data {
            for rel in ["Programs/Python", "pnpm", "uv", "pip"] {
                candidates.push(lad.join(rel));
            }
        }
        if let Some(ad) = inputs.app_data {
            candidates.push(ad.join("npm"));
        }
        candidates.extend(inputs.extra_read_dirs.iter().cloned());

        Self::filter_safe_read_dirs(
            &ws_canon,
            candidates,
            inputs.home_dir,
            &policy,
            inputs.skip_windows_system_roots,
        )
    }

    /// Filter and canonicalize explicit `extra_read_dirs` through the same fail-closed boundary
    /// rules as toolchain discovery: rejects non-absolute paths, non-existent/non-directory paths,
    /// drive/filesystem roots, `$HOME`/`%USERPROFILE%` root, paths inside `workspace_root`,
    /// Windows system roots (when skipped), and any built-in/custom/home secret paths (checked on
    /// both raw lexical and canonicalized paths).
    pub fn sanitize_extra_read_dirs(
        workspace_root: &Path,
        extra_read_dirs: &[PathBuf],
        extra_deny_paths: &[String],
        home_dir: Option<&Path>,
        skip_windows_system_roots: bool,
    ) -> Vec<PathBuf> {
        let policy = SensitivePathPolicy::with_extra_deny_paths(extra_deny_paths.to_vec());
        let ws_canon = workspace_root
            .canonicalize()
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(workspace_root));
        Self::filter_safe_read_dirs(
            &ws_canon,
            extra_read_dirs.to_vec(),
            home_dir,
            &policy,
            skip_windows_system_roots,
        )
    }

    fn filter_safe_read_dirs(
        ws_canon: &Path,
        candidates: Vec<PathBuf>,
        home_dir: Option<&Path>,
        policy: &SensitivePathPolicy,
        skip_windows_system_roots: bool,
    ) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();

        for raw in candidates {
            if !raw.is_absolute() {
                continue;
            }
            let Ok(canon_raw) = raw.canonicalize() else {
                continue;
            };
            let canon = strip_verbatim_prefix(&canon_raw);
            if !canon.is_dir() {
                continue;
            }
            if is_drive_or_fs_root(&canon) {
                continue;
            }
            if is_user_home_root(&canon, home_dir) {
                continue;
            }
            if paths_equal(&canon, ws_canon) || is_path_inside_root(ws_canon, &canon) {
                continue;
            }
            if skip_windows_system_roots && is_windows_system_root(&canon) {
                continue;
            }
            if is_sensitive_or_home_secret(&raw, home_dir, policy)
                || is_sensitive_or_home_secret(&canon, home_dir, policy)
            {
                continue;
            }
            let dedup_key = if cfg!(windows) {
                normalize_lexical_path(&canon.to_string_lossy()).to_ascii_lowercase()
            } else {
                canon.to_string_lossy().into_owned()
            };
            if seen.insert(dedup_key) {
                out.push(canon);
            }
        }

        out
    }
}

/// Resolve and validate the child working directory so it always stays inside `canonical_workspace`.
pub fn resolve_sandbox_cwd(cmd: &Command, canonical_workspace: &Path) -> io::Result<PathBuf> {
    let raw = match cmd.get_current_dir() {
        Some(dir) => dir.to_path_buf(),
        None => canonical_workspace.to_path_buf(),
    };
    let canon = strip_verbatim_prefix(&raw.canonicalize()?);
    if !canon.is_dir() || !canonical_stays_within_root(canonical_workspace, &canon) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "sandboxed child cwd `{}` escapes workspace `{}`",
                canon.display(),
                canonical_workspace.display()
            ),
        ));
    }
    Ok(canon)
}

/// Build the filtered environment pairs forwarded to a sandboxed child process.
///
/// Always forces `TEMP` / `TMP` (Windows) or `TMPDIR` (Unix) to `private_tmp`, and ensures a safe
/// filtered baseline when `cmd` has not already configured an explicit environment block.
pub fn build_filtered_child_env(cmd: &Command, private_tmp: &Path) -> Vec<(OsString, OsString)> {
    let mut pairs: Vec<(OsString, OsString)> = Vec::new();
    let explicit: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();

    if explicit.is_empty() {
        let allowlist = default_safe_env_allowlist();
        for (k, v) in std::env::vars_os() {
            if is_allowed_env_name(&k, &allowlist) {
                pairs.push((k, v));
            }
        }
    } else {
        for (k, v) in explicit {
            if let Some(val) = v {
                pairs.push((k.to_os_string(), val.to_os_string()));
            }
        }
    }

    let tmp_os = private_tmp.as_os_str().to_os_string();
    if cfg!(windows) {
        upsert_env(&mut pairs, "TEMP", tmp_os.clone(), true);
        upsert_env(&mut pairs, "TMP", tmp_os, true);
        for required in ["SystemRoot", "WINDIR", "ComSpec"] {
            if !has_env(&pairs, required, true) {
                if let Some(val) = std::env::var_os(required) {
                    pairs.push((OsString::from(required), val));
                }
            }
        }
        if !has_env(&pairs, "PATH", true) {
            if let Some(val) = std::env::var_os("PATH") {
                pairs.push((OsString::from("PATH"), val));
            }
        }
    } else {
        upsert_env(&mut pairs, "TMPDIR", tmp_os, false);
        if !has_env(&pairs, "PATH", false) {
            let fallback = std::env::var_os("PATH")
                .unwrap_or_else(|| OsString::from("/usr/local/bin:/usr/bin:/bin"));
            pairs.push((OsString::from("PATH"), fallback));
        }
    }

    // Strip all relative/empty/drive-relative `PATH` entries (Quick-Win #2 parity) even for
    // direct `ProcessLauncher` / MCP launches that do not go through `elfin-tools` shell prep.
    for (k, v) in &mut pairs {
        if k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")) {
            *v = sanitize_path_env(v);
        }
    }

    pairs
}

/// Overlay host-injected proxy and credential-broker environment variables onto `pairs` so
/// model-supplied command overrides can never tamper with `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
/// or `ELFIN_BROKER_*` placeholder bindings.
pub fn apply_host_injected_env(
    pairs: &mut Vec<(OsString, OsString)>,
    host_env: &[(String, String)],
) {
    let ci = cfg!(windows);
    for (k, v) in host_env {
        upsert_env(pairs, k, OsString::from(v), ci);
    }
}

fn is_strict_absolute_path_entry(entry: &Path) -> bool {
    if entry.as_os_str().is_empty() {
        return false;
    }
    let check = |p: &Path| {
        if !p.is_absolute() {
            return false;
        }
        #[cfg(windows)]
        {
            matches!(p.components().next(), Some(Component::Prefix(_))) && p.has_root()
        }
        #[cfg(not(windows))]
        {
            p.has_root()
        }
    };
    match entry.to_str() {
        Some(s) => {
            let trimmed = s.trim().trim_matches('"').trim();
            !trimmed.is_empty() && check(Path::new(trimmed))
        }
        None => check(entry),
    }
}

fn sanitize_path_env(raw: &OsStr) -> OsString {
    let kept: Vec<PathBuf> = std::env::split_paths(raw)
        .filter(|entry| is_strict_absolute_path_entry(entry))
        .collect();
    if let Ok(joined) = std::env::join_paths(&kept) {
        return joined;
    }
    let sep = if cfg!(windows) { ";" } else { ":" };
    let mut out = OsString::new();
    for (idx, p) in kept.iter().enumerate() {
        if idx > 0 {
            out.push(sep);
        }
        out.push(p.as_os_str());
    }
    out
}

fn has_env(pairs: &[(OsString, OsString)], key: &str, ci: bool) -> bool {
    pairs.iter().any(|(k, _)| {
        k.to_str().is_some_and(|s| {
            if ci {
                s.eq_ignore_ascii_case(key)
            } else {
                s == key
            }
        })
    })
}

fn upsert_env(pairs: &mut Vec<(OsString, OsString)>, key: &str, value: OsString, ci: bool) {
    if let Some((_, existing)) = pairs.iter_mut().find(|(k, _)| {
        k.to_str().is_some_and(|s| {
            if ci {
                s.eq_ignore_ascii_case(key)
            } else {
                s == key
            }
        })
    }) {
        *existing = value;
    } else {
        pairs.push((OsString::from(key), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_fs::create_private_dir_all;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "elfin_inplace_policy_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sensitive_scanner_masks_secrets_exempts_safe_templates_and_skips_heavy_dirs() {
        let ws = temp_dir("scan");
        fs::write(ws.join(".env"), "SECRET=1").unwrap();
        fs::write(ws.join(".env.local"), "SECRET=2").unwrap();
        fs::write(ws.join(".env.example"), "EXAMPLE=1").unwrap();
        fs::write(ws.join(".env.sample"), "SAMPLE=1").unwrap();
        fs::write(ws.join(".env.template"), "TEMPLATE=1").unwrap();
        create_private_dir_all(&ws.join("sub")).unwrap();
        fs::write(ws.join("sub/.env.production"), "PROD=1").unwrap();
        fs::write(ws.join("sub/.env.example"), "SAFE=1").unwrap();
        create_private_dir_all(&ws.join(".git/hooks")).unwrap();
        create_private_dir_all(&ws.join(".git/objects")).unwrap();
        fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        create_private_dir_all(&ws.join("target/debug")).unwrap();
        fs::write(ws.join("target/debug/.env"), "IGNORED=1").unwrap();
        fs::write(ws.join("custom.secret"), "CUSTOM=1").unwrap();

        let scanner = SensitivePathScanner::new(&["*.secret".to_string()]);
        let hits = scanner.scan_workspace(&ws).unwrap();
        let rels: Vec<String> = hits
            .iter()
            .map(|h| {
                h.lexical_path
                    .strip_prefix(strip_verbatim_prefix(&ws.canonicalize().unwrap()))
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();

        assert!(rels.contains(&".env".to_string()), "{rels:?}");
        assert!(rels.contains(&".env.local".to_string()), "{rels:?}");
        assert!(
            rels.contains(&"sub/.env.production".to_string()),
            "{rels:?}"
        );
        assert!(rels.contains(&".git/hooks".to_string()), "{rels:?}");
        assert!(rels.contains(&".git/config".to_string()), "{rels:?}");
        assert!(rels.contains(&"custom.secret".to_string()), "{rels:?}");

        assert!(!rels.contains(&".env.example".to_string()), "{rels:?}");
        assert!(!rels.contains(&".env.sample".to_string()), "{rels:?}");
        assert!(!rels.contains(&".env.template".to_string()), "{rels:?}");
        assert!(!rels.contains(&"sub/.env.example".to_string()), "{rels:?}");
        assert!(!rels.contains(&".git".to_string()), "{rels:?}");
        assert!(!rels.contains(&".git/HEAD".to_string()), "{rels:?}");
        assert!(!rels.contains(&"target/debug/.env".to_string()), "{rels:?}");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn toolchain_discovery_excludes_home_root_workspace_and_sensitive_dirs() {
        let base = temp_dir("toolchain");
        let home = base.join("home");
        let ws = home.join("project");
        let cargo_dir = home.join(".cargo");
        let ssh_dir = home.join(".ssh");
        let aws_dir = home.join(".aws");
        let elfin_dir = home.join(".elfin");
        let custom_tool = base.join("my_sdk/bin");
        for d in [
            &ws,
            &cargo_dir,
            &ssh_dir,
            &aws_dir,
            &elfin_dir,
            &custom_tool,
        ] {
            create_private_dir_all(d).unwrap();
        }

        let joined_path = std::env::join_paths([
            PathBuf::from("."),
            PathBuf::from("relative/bin"),
            home.clone(),
            ws.clone(),
            ssh_dir.clone(),
            custom_tool.clone(),
        ])
        .unwrap();

        let discovered = ToolchainDiscovery::discover_from_inputs(ToolchainDiscoveryInputs {
            workspace_root: &ws,
            extra_read_dirs: &[home.clone(), aws_dir.clone(), elfin_dir.clone()],
            extra_deny_paths: &[],
            home_dir: Some(&home),
            path_env: Some(&joined_path),
            env_roots: vec![cargo_dir.clone()],
            local_app_data: None,
            app_data: None,
            skip_windows_system_roots: false,
        });

        let canon = |p: &Path| strip_verbatim_prefix(&p.canonicalize().unwrap());
        assert!(discovered.contains(&canon(&cargo_dir)), "{discovered:?}");
        assert!(discovered.contains(&canon(&custom_tool)), "{discovered:?}");
        assert!(!discovered.contains(&canon(&home)), "{discovered:?}");
        assert!(!discovered.contains(&canon(&ws)), "{discovered:?}");
        assert!(!discovered.contains(&canon(&ssh_dir)), "{discovered:?}");
        assert!(!discovered.contains(&canon(&aws_dir)), "{discovered:?}");
        assert!(!discovered.contains(&canon(&elfin_dir)), "{discovered:?}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn workspace_identity_hex_is_deterministic_32_hex_chars() {
        let a = workspace_identity_hex(Path::new("/tmp/MyRepo")).unwrap();
        let b = workspace_identity_hex(Path::new("/tmp/myrepo")).unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a, b);
    }

    #[test]
    fn sanitize_extra_read_dirs_blocks_home_secrets_workspace_and_relative_paths() {
        let base = temp_dir("extra_read");
        let home = base.join("home");
        let ws = home.join("repo");
        let ws_sub = ws.join("sub");
        let ssh_dir = home.join(".ssh");
        let sdk_dir = base.join("external_sdk");
        for d in [&ws_sub, &ssh_dir, &sdk_dir] {
            create_private_dir_all(d).unwrap();
        }
        let filtered = ToolchainDiscovery::sanitize_extra_read_dirs(
            &ws,
            &[
                PathBuf::from("relative/dir"),
                home.clone(),
                ssh_dir.clone(),
                ws.clone(),
                ws_sub.clone(),
                sdk_dir.clone(),
            ],
            &[],
            Some(&home),
            false,
        );
        let canon = |p: &Path| strip_verbatim_prefix(&p.canonicalize().unwrap());
        assert_eq!(filtered, vec![canon(&sdk_dir)]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn build_filtered_child_env_strips_relative_path_entries() {
        let sep = if cfg!(windows) { ";" } else { ":" };
        let good = if cfg!(windows) {
            r"C:\Windows\System32"
        } else {
            "/usr/bin"
        };
        let dirty = ["", ".", "./bin", "bin", "../tools", "C:foo", "\\bin", good].join(sep);
        let mut cmd = Command::new("echo");
        cmd.env("PATH", dirty);
        let pairs = build_filtered_child_env(&cmd, Path::new("/tmp/private"));
        let path_val = pairs
            .iter()
            .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
            .map(|(_, v)| v.as_os_str())
            .expect("PATH present");
        let entries: Vec<PathBuf> = std::env::split_paths(path_val).collect();
        assert_eq!(entries, vec![PathBuf::from(good)]);
    }
}
