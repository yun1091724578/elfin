//! Workspace sensitive-path scanning, toolchain discovery, and shared policy helpers for the
//! in-place workspace OS sandbox.

use super::config::check_workspace_root_not_unsafe;
use crate::error::SandboxError;
use corin_process::{default_safe_env_allowlist, is_allowed_env_name};
use elfin_fs::{
    canonical_stays_within_root, sanitize_path_env_value, sha256_bytes_hex, strip_verbatim_prefix,
    user_home_dir,
};
pub use elfin_ir::path_policy::{HOME_SECRET_FILES, HOME_SECRET_SUBDIRS};
use elfin_ir::{normalize_lexical_path, SensitivePathMatchKind, SensitivePathPolicy};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const DEFAULT_SCAN_MAX_DEPTH: usize = 12;
const DEFAULT_SCAN_MAX_ENTRIES: usize = 50_000;

/// Heavy build/dependency subtrees skipped during recursive sensitive-path traversal.
/// Note: `build` and `dist` are intentionally NOT skipped so `.env*` files placed in output
/// folders are still discovered and masked; explicit `extra_deny_paths` are also resolved
/// directly regardless of this list.
const SKIPPED_HEAVY_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    "__pycache__",
];

/// Classification of `<workspace>/.git` inspected strictly via `symlink_metadata()` (never
/// following symlinks or Windows reparse points).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceGitKind {
    /// No `<workspace>/.git` entry exists.
    Absent,
    /// Standard `.git` directory.
    Directory,
    /// Regular `.git` file (Git worktree or submodule pointer).
    File,
    /// Symlink or Windows reparse point at `<workspace>/.git` (must be refused/masked).
    Symlink,
}

/// Inspect `<workspace>/.git` strictly via `symlink_metadata()` without following symlinks.
pub fn inspect_workspace_git(workspace_root: &Path) -> WorkspaceGitKind {
    let git_path = workspace_root.join(".git");
    let Ok(meta) = git_path.symlink_metadata() else {
        return WorkspaceGitKind::Absent;
    };
    if is_reparse_or_symlink(&meta) {
        WorkspaceGitKind::Symlink
    } else if meta.is_dir() {
        WorkspaceGitKind::Directory
    } else if meta.is_file() {
        WorkspaceGitKind::File
    } else {
        WorkspaceGitKind::Symlink
    }
}

/// Canonicalize `workspace_root`, confirm it is an existing directory, and fail closed if it
/// resolves to a filesystem/drive root, `$HOME`/`%USERPROFILE%`, or `std::env::temp_dir()`.
pub fn validate_workspace_root(workspace_root: &Path) -> Result<PathBuf, SandboxError> {
    if workspace_root.as_os_str().is_empty() {
        return Err(SandboxError::InvalidConfig(
            "in-place sandbox workspace_root must not be empty".into(),
        ));
    }
    let canonical_ws = strip_verbatim_prefix(&workspace_root.canonicalize()?);
    if !canonical_ws.is_dir() {
        return Err(SandboxError::InvalidConfig(format!(
            "workspace root is not a directory: {}",
            canonical_ws.display()
        )));
    }
    check_workspace_root_not_unsafe(
        &canonical_ws,
        user_home_dir().as_deref(),
        &std::env::temp_dir(),
    )?;
    Ok(canonical_ws)
}

/// Result of scanning a workspace for sensitive files and directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveScanResult {
    pub targets: Vec<SensitiveTarget>,
    /// `true` when the bounded walk hit `max_depth` or `max_entries`.
    pub truncated: bool,
}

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

    pub fn with_limits(mut self, max_depth: usize, max_entries: usize) -> Self {
        self.max_depth = max_depth;
        self.max_entries = max_entries;
        self
    }

    pub fn policy(&self) -> &SensitivePathPolicy {
        &self.policy
    }

    /// Scan `workspace_root` for sensitive files and directories, returning both discovered
    /// targets and whether the bounded traversal hit `max_depth` or `max_entries`.
    ///
    /// Explicit `extra_deny_paths` are ALWAYS resolved directly even when located under
    /// `SKIPPED_HEAVY_DIRS` or beyond `max_depth` / `max_entries`.
    pub fn scan(&self, workspace_root: &Path) -> io::Result<SensitiveScanResult> {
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
            truncated: false,
            results: &mut results,
            seen: &mut seen,
        };

        self.scan_git_sensitive_entries(&mut state, &canonical_ws.join(".git"));
        self.walk_dir_inner(&mut state, &canonical_ws, "", 0);
        self.resolve_explicit_extra_denies(&mut state);
        let truncated = state.truncated;

        results.sort_by(|a, b| {
            a.lexical_path
                .cmp(&b.lexical_path)
                .then_with(|| a.kind.cmp(&b.kind))
        });
        Ok(SensitiveScanResult {
            targets: results,
            truncated,
        })
    }

    /// Scan `workspace_root` for sensitive files and directories (`.env*` excluding safe templates,
    /// `.git/hooks`, `.git/config`, `.ssh`, `.aws`, `.gnupg`, `.netrc`, and `extra_deny_paths`).
    pub fn scan_workspace(&self, workspace_root: &Path) -> io::Result<Vec<SensitiveTarget>> {
        self.scan(workspace_root).map(|r| r.targets)
    }

    fn resolve_explicit_extra_denies(&self, state: &mut WalkState<'_>) {
        for raw_pat in &self.policy.extra_deny_paths {
            let norm = normalize_lexical_path(raw_pat);
            if norm.is_empty() || norm.starts_with('/') || norm.contains("..") {
                continue;
            }
            if !norm.contains('*') && !norm.contains('?') {
                let candidate = state.canonical_ws.join(&norm);
                if let Ok(meta) = candidate.symlink_metadata() {
                    let kind = if !is_reparse_or_symlink(&meta) && meta.is_dir() {
                        SensitiveTargetKind::Directory
                    } else {
                        SensitiveTargetKind::File
                    };
                    self.record_target(state, candidate, &meta, kind);
                }
                continue;
            }
            // For glob patterns anchored under a concrete directory prefix (e.g.
            // `target/debug/*.key` or `node_modules/pkg/.env*`), scan that concrete directory
            // directly so `SKIPPED_HEAVY_DIRS` and entry/depth caps cannot drop them.
            let prefix_segs: Vec<&str> = norm
                .split('/')
                .take_while(|seg| !seg.contains('*') && !seg.contains('?'))
                .collect();
            if prefix_segs.is_empty() {
                continue;
            }
            let prefix_rel = prefix_segs.join("/");
            let prefix_dir = state.canonical_ws.join(&prefix_rel);
            let Ok(meta) = prefix_dir.symlink_metadata() else {
                continue;
            };
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&prefix_dir) else {
                continue;
            };
            for entry in entries.flatten().take(4096) {
                let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let rel = format!("{prefix_rel}/{name_str}");
                if self.policy.is_sensitive(&rel) {
                    let abs_path = entry.path();
                    if let Ok(em) = abs_path.symlink_metadata() {
                        let kind = if !is_reparse_or_symlink(&em) && em.is_dir() {
                            SensitiveTargetKind::Directory
                        } else {
                            SensitiveTargetKind::File
                        };
                        self.record_target(state, abs_path, &em, kind);
                    }
                }
            }
        }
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
        if depth > self.max_depth {
            state.truncated = true;
            return;
        }
        if state.visited >= self.max_entries {
            state.truncated = true;
            return;
        }
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        for entry_res in read_dir {
            if state.visited >= self.max_entries {
                state.truncated = true;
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

            // Special-case `.git`: keep normal `.git` dirs/files readable (protected RO by OS
            // backends) unless explicitly denied by `extra_deny_paths`, while ALWAYS denying
            // `.git` symlinks and protecting `.git/hooks` + `.git/config`.
            if name_str.eq_ignore_ascii_case(".git") {
                let Ok(meta) = abs_path.symlink_metadata() else {
                    continue;
                };
                let is_link = is_reparse_or_symlink(&meta);
                let is_dir = !is_link && meta.is_dir();
                if is_link {
                    self.record_target(state, abs_path, &meta, SensitiveTargetKind::File);
                    continue;
                }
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
                let Ok(meta) = abs_path.symlink_metadata() else {
                    continue;
                };
                let is_link = is_reparse_or_symlink(&meta);
                let kind = if !is_link && meta.is_dir() {
                    SensitiveTargetKind::Directory
                } else {
                    SensitiveTargetKind::File
                };
                self.record_target(state, abs_path, &meta, kind);
                // Do not descend into an already-denied sensitive directory.
                continue;
            }

            // Fast path: use `DirEntry::file_type()` (populated directly from `WIN32_FIND_DATA`
            // / `d_type` with zero per-file `CreateFileW`/`lstat` syscalls) to skip non-directory
            // files and heavy build directories; verify real non-reparse directories with
            // `symlink_metadata()` before descending.
            if is_skipped_heavy_dir(name_str) {
                continue;
            }
            let maybe_dir = match entry.file_type() {
                Ok(ft) => ft.is_dir() && !ft.is_symlink(),
                Err(_) => true,
            };
            if maybe_dir {
                let Ok(meta) = abs_path.symlink_metadata() else {
                    continue;
                };
                if !is_reparse_or_symlink(&meta) && meta.is_dir() {
                    self.walk_dir_inner(state, &abs_path, &rel, depth + 1);
                }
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
    truncated: bool,
    results: &'a mut Vec<SensitiveTarget>,
    seen: &'a mut BTreeSet<PathBuf>,
}

/// Fill `buf` with cryptographically secure random bytes from `/dev/urandom` on Unix.
#[cfg(unix)]
pub(crate) fn fill_os_random_unix(buf: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom")?;
    f.read_exact(buf)
}

/// Generate a 128-bit lowercase hexadecimal CSPRNG token on Unix.
#[cfg(unix)]
pub(crate) fn random_hex_128_unix() -> io::Result<String> {
    let mut raw = [0u8; 16];
    fill_os_random_unix(&mut raw)?;
    Ok(encode_hex_lower(&raw))
}

/// Encode bytes as lowercase ASCII hexadecimal.
pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_skipped_heavy_dir(name: &str) -> bool {
    SKIPPED_HEAVY_DIRS
        .iter()
        .any(|skip| name.eq_ignore_ascii_case(skip))
}

pub(super) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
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
    let full = sha256_bytes_hex(normalized.as_bytes());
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

/// Precomputed canonical home-secret and AppData boundaries so batch checks (e.g.
/// [`ToolchainDiscovery::filter_safe_read_dirs`]) resolve static roots ONCE instead of repeating
/// thousands of per-candidate `CreateFileW` / `canonicalize` syscalls.
struct HomeSecretBoundaries {
    home_ancestors: Vec<PathBuf>,
    home_secrets: Vec<PathBuf>,
}

impl HomeSecretBoundaries {
    fn build(home_dir: Option<&Path>) -> Self {
        let mut home_ancestors = Vec::new();
        let mut home_secrets = Vec::new();
        let resolve = |p: &Path| {
            elfin_fs::resolve_path_with_ancestors(p, elfin_fs::DEFAULT_MAX_SYMLINK_HOPS)
                .unwrap_or_else(|| strip_verbatim_prefix(p))
        };
        if let Some(home) = home_dir {
            let home_canon = resolve(home);
            home_ancestors.push(home_canon.clone());
            for rel in HOME_SECRET_SUBDIRS.iter().chain(HOME_SECRET_FILES.iter()) {
                home_secrets.push(resolve(&home_canon.join(rel)));
            }
            for rel in ["AppData", "AppData/Roaming", "AppData/Local"] {
                home_ancestors.push(resolve(&home_canon.join(rel)));
            }
        }
        #[cfg(windows)]
        for env_key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                home_ancestors.push(resolve(Path::new(&val)));
            }
        }
        Self {
            home_ancestors,
            home_secrets,
        }
    }

    fn matches_lexical(candidate: &Path, policy: &SensitivePathPolicy) -> bool {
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
        false
    }

    /// Pure in-memory boundary check against an already-resolved canonical candidate path.
    fn blocks_resolved(&self, resolved_candidate: &Path) -> bool {
        // Reject `$HOME` / AppData roots AND any ancestor containing them (`/home`, `C:\Users`).
        for anc in &self.home_ancestors {
            if paths_equal(resolved_candidate, anc) || path_has_prefix(anc, resolved_candidate) {
                return true;
            }
        }
        // Bidirectional check against all SSOT home secret subdirs & files: reject descendants
        // inside a secret AND ancestors that contain a secret (`$HOME/.config`, `$HOME/.cargo`).
        for secret in &self.home_secrets {
            if paths_equal(resolved_candidate, secret)
                || path_has_prefix(resolved_candidate, secret)
                || path_has_prefix(secret, resolved_candidate)
            {
                return true;
            }
        }
        false
    }
}

fn path_has_prefix(path: &Path, prefix: &Path) -> bool {
    let mut p_it = path.components();
    for pre in prefix.components() {
        let Some(cur) = p_it.next() else {
            return false;
        };
        let eq = if cfg!(windows) {
            cur.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&pre.as_os_str().to_string_lossy())
        } else {
            cur == pre
        };
        if !eq {
            return false;
        }
    }
    true
}

/// Returns `true` if `candidate` matches built-in sensitive components, `extra_deny_paths`,
/// home-directory secret roots (from [`HOME_SECRET_SUBDIRS`] / [`HOME_SECRET_FILES`]), OR is an
/// ancestor of `$HOME` / `%USERPROFILE%`, any home secret entry (e.g. `/home`, `C:\Users`,
/// `$HOME/.config`, `$HOME/.cargo`, `$HOME/.poetry`), or `%APPDATA%`/`%LOCALAPPDATA%` roots.
pub fn is_sensitive_or_home_secret(
    candidate: &Path,
    home_dir: Option<&Path>,
    policy: &SensitivePathPolicy,
) -> bool {
    if HomeSecretBoundaries::matches_lexical(candidate, policy) {
        return true;
    }
    let bounds = HomeSecretBoundaries::build(home_dir);
    let resolved =
        elfin_fs::resolve_path_with_ancestors(candidate, elfin_fs::DEFAULT_MAX_SYMLINK_HOPS)
            .unwrap_or_else(|| strip_verbatim_prefix(candidate));
    bounds.blocks_resolved(&resolved)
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
        let home = user_home_dir();
        let path_env = std::env::var_os("PATH");
        let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let app_data = std::env::var_os("APPDATA").map(PathBuf::from);
        let env_vars = [
            "RUSTUP_HOME",
            "VIRTUAL_ENV",
            "CONDA_PREFIX",
            "GOPATH",
            "NVM_DIR",
            "FNM_DIR",
            "VOLTA_HOME",
            "PYENV_ROOT",
            "MISE_DATA_DIR",
            "ASDF_DIR",
            "UV_CACHE_DIR",
            "PIP_CACHE_DIR",
        ];
        let mut env_roots: Vec<PathBuf> = env_vars
            .iter()
            .filter_map(std::env::var_os)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .collect();
        // Narrow CARGO_HOME and POETRY_HOME to non-credential subdirectories so
        // `credentials`/`credentials.toml`/`auth.toml` are never auto-exposed.
        if let Some(cargo_home) = std::env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(cargo_home);
            env_roots.push(base.join("bin"));
            env_roots.push(base.join("registry"));
            env_roots.push(base.join("git"));
        }
        if let Some(poetry_home) = std::env::var_os("POETRY_HOME").filter(|v| !v.is_empty()) {
            env_roots.push(PathBuf::from(poetry_home).join("bin"));
        }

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
                ".cargo/bin",
                ".cargo/registry",
                ".cargo/git",
                ".rustup",
                ".nvm",
                ".fnm",
                ".volta",
                ".pyenv",
                ".poetry/bin",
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
        let home_bounds = HomeSecretBoundaries::build(home_dir);
        let home_canon = home_dir.map(|h| {
            h.canonicalize()
                .map(|p| strip_verbatim_prefix(&p))
                .unwrap_or_else(|_| strip_verbatim_prefix(h))
        });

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
            if home_canon
                .as_deref()
                .is_some_and(|hc| paths_equal(&canon, hc))
            {
                continue;
            }
            if paths_equal(&canon, ws_canon) || path_has_prefix(&canon, ws_canon) {
                continue;
            }
            if skip_windows_system_roots && is_windows_system_root(&canon) {
                continue;
            }
            if HomeSecretBoundaries::matches_lexical(&raw, policy)
                || HomeSecretBoundaries::matches_lexical(&canon, policy)
                || home_bounds.blocks_resolved(&canon)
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
    resolve_sandbox_cwd_with_extra_writes(cmd, canonical_workspace, &[])
}

/// Resolve and validate the child working directory so it stays inside `canonical_workspace` or
/// any explicitly configured writable root (`extra_write_dirs`).
pub fn resolve_sandbox_cwd_with_extra_writes(
    cmd: &Command,
    canonical_workspace: &Path,
    extra_write_dirs: &[PathBuf],
) -> io::Result<PathBuf> {
    let raw = match cmd.get_current_dir() {
        Some(dir) => dir.to_path_buf(),
        None => canonical_workspace.to_path_buf(),
    };
    let canon = strip_verbatim_prefix(&raw.canonicalize()?);
    let within_allowed = canon.is_dir()
        && (canonical_stays_within_root(canonical_workspace, &canon)
            || extra_write_dirs
                .iter()
                .any(|root| canonical_stays_within_root(root, &canon)));
    if !within_allowed {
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
        // AppContainer children receive a fresh `LOCALAPPDATA`; pin `PSModulePath` empty when not
        // explicitly provided so PowerShell 5.1 never falls back to host machine registry module
        // paths and stalls rebuilding `ModuleAnalysisCache`.
        if !has_env(&pairs, "PSModulePath", true) {
            pairs.push((OsString::from("PSModulePath"), OsString::new()));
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
            *v = sanitize_path_env_value(v);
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

    #[test]
    fn workspace_identity_hex_and_path_env_sanitization_are_deterministic() {
        let a = workspace_identity_hex(Path::new("/tmp/MyRepo")).unwrap();
        let b = workspace_identity_hex(Path::new("/tmp/myrepo")).unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a, b);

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

        if cfg!(windows) {
            let psmp = pairs
                .iter()
                .find(|(k, _)| {
                    k.to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("PSModulePath"))
                })
                .map(|(_, v)| v.as_os_str());
            assert_eq!(psmp, Some(OsStr::new("")));

            let mut explicit_psmp = Command::new("echo");
            explicit_psmp.env("PSModulePath", r"C:\CustomModules");
            let explicit_pairs =
                build_filtered_child_env(&explicit_psmp, Path::new("/tmp/private"));
            let preserved = explicit_pairs
                .iter()
                .find(|(k, _)| {
                    k.to_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("PSModulePath"))
                })
                .map(|(_, v)| v.as_os_str());
            assert_eq!(preserved, Some(OsStr::new(r"C:\CustomModules")));
        }
    }
}
