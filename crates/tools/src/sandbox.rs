//! Canonical workspace path confinement for `tools@1`.
//!
//! Confines every `read_file`, `edit_file`, `search_files`, and `shell` working-directory (`cwd`)
//! path strictly inside `workspace_root` (blocking `..` traversal, symlink escapes, and
//! NUL/device path tricks).
//!
//! **Security scope note**: this module provides path and working-directory confinement only —
//! it is **not** an OS kernel sandbox (such as macOS Seatbelt, Linux Landlock/seccomp, or
//! Windows AppContainer). Subprocesses spawned by `shell` are mitigated via workspace `cwd`,
//! environment-variable allowlisting, and OS process-tree termination (Windows Job Objects /
//! Unix process groups), and should be further governed via `approval@1` or out-of-process T3
//! isolation for untrusted workloads.

use crate::error::{ToolsError, ToolsResult};

use elfin_ir::{has_ntfs_ads_colon, is_windows_reserved_device_name, SensitivePathPolicy};
use std::path::{Component, Path, PathBuf, Prefix};

/// Preserve the normal OS canonical form. Only retry a denied Windows
/// drive-name query, never a missing path, inaccessible handle or invalid name.
pub(crate) fn canonicalize(path: impl AsRef<Path>) -> std::io::Result<PathBuf> {
    let path = path.as_ref();
    match std::fs::canonicalize(path) {
        #[cfg(windows)]
        Err(error) if error.raw_os_error() == Some(5) => {
            crate::windows_path::verified_path(path).ok_or(error)
        }
        result => result,
    }
}

#[cfg(windows)]
pub use crate::windows_path::bind_workspace_drives;

pub const MAX_EXTRA_READ_ROOTS: usize = 16;

#[derive(Debug, Clone)]
pub struct WorkspaceSandbox {
    lease: Option<std::sync::Arc<crate::workspace_lease::WorkspaceLease>>,
    canonical_root: PathBuf,
    is_git_root: bool,
    extra_read_roots: Vec<PathBuf>,
    extra_write_roots: Vec<PathBuf>,
    host_full_access: bool,
    sensitive_policy: SensitivePathPolicy,
}

fn canonicalize_extra_roots(
    label: &str,
    workspace_canon: &Path,
    roots: &[String],
) -> ToolsResult<Vec<PathBuf>> {
    if roots.len() > MAX_EXTRA_READ_ROOTS {
        return Err(ToolsError::Config(format!(
            "{label} has {} entries, exceeding maximum of {MAX_EXTRA_READ_ROOTS}",
            roots.len()
        )));
    }
    let mut canonical_extras = Vec::with_capacity(roots.len());
    for extra in roots {
        let trimmed = extra.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(ToolsError::Config(format!(
                "{label} entries must be non-empty paths without NUL bytes"
            )));
        }
        let canon = canonicalize(trimmed).map_err(|e| {
            ToolsError::Config(format!("failed to canonicalize {label} `{trimmed}`: {e}"))
        })?;
        if !canon.is_dir() {
            return Err(ToolsError::Config(format!(
                "{label} `{trimmed}` is not a directory"
            )));
        }
        if canon != workspace_canon && !canonical_extras.contains(&canon) {
            canonical_extras.push(canon);
        }
    }
    Ok(canonical_extras)
}

/// Use link metadata so Windows junctions and non-symlink reparse tags also
/// stay off the ordinary-file fast path.
pub(crate) fn is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn slash_components(path: &Path) -> String {
    let mut result = String::with_capacity(path.as_os_str().len());
    for component in path.components() {
        if !result.is_empty() {
            result.push('/');
        }
        result.push_str(&component.as_os_str().to_string_lossy());
    }
    result
}

impl WorkspaceSandbox {
    /// Build the same canonical path policy on the host and in the worker.
    /// Cross-process admission is a separate, host-only step for remote tools.
    pub(crate) fn from_config(cfg: &crate::ToolsPluginConfig) -> ToolsResult<Self> {
        Ok(Self::with_roots(
            cfg.resolve_workspace_root()?,
            &cfg.extra_read_roots,
            &cfg.extra_write_roots,
            cfg.host_full_access,
        )?
        .with_extra_deny_paths(cfg.extra_deny_paths.clone()))
    }

    pub(crate) fn registered(mut self, private: bool) -> ToolsResult<Self> {
        self.lease = Some(std::sync::Arc::new(if private {
            let lease = crate::workspace_lease::WorkspaceLease::exclusive(&self.canonical_root)
                .map_err(|e| ToolsError::Config(e.to_string()))?;
            if self
                .canonical_root
                .join(".elfin-drive.owner")
                .try_exists()
                .unwrap_or(true)
            {
                return Err(ToolsError::Config("retained workspace".into()));
            }
            lease
        } else {
            crate::workspace_lease::WorkspaceLease::ordinary(
                &self.canonical_root,
                &self.extra_write_roots,
                self.host_full_access,
            )?
        }));
        Ok(self)
    }
    pub fn new(workspace_root: impl AsRef<Path>) -> ToolsResult<Self> {
        Self::with_extra_read_roots(workspace_root, &[])
    }

    pub fn with_extra_read_roots(
        workspace_root: impl AsRef<Path>,
        extra_roots: &[String],
    ) -> ToolsResult<Self> {
        Self::with_roots(workspace_root, extra_roots, &[], false)
    }

    pub fn with_roots(
        workspace_root: impl AsRef<Path>,
        extra_read_roots: &[String],
        extra_write_roots: &[String],
        host_full_access: bool,
    ) -> ToolsResult<Self> {
        let raw = workspace_root.as_ref();
        let canonical = canonicalize(raw).map_err(|e| {
            ToolsError::Config(format!(
                "failed to canonicalize workspace root `{}`: {e}",
                raw.display()
            ))
        })?;
        if !canonical.is_dir() {
            return Err(ToolsError::Config(format!(
                "workspace root `{}` is not a directory",
                raw.display()
            )));
        }
        let canonical_reads =
            canonicalize_extra_roots("extra_read_roots", &canonical, extra_read_roots)?;
        let canonical_writes =
            canonicalize_extra_roots("extra_write_roots", &canonical, extra_write_roots)?;
        let is_git_root = canonical.join(".git").exists();
        Ok(Self {
            lease: None,
            canonical_root: canonical,
            is_git_root,
            extra_read_roots: canonical_reads,
            extra_write_roots: canonical_writes,
            host_full_access,
            sensitive_policy: SensitivePathPolicy::builtin(),
        })
    }

    /// Enable or disable unrestricted host path resolution (Full Access mode) while preserving
    /// sensitive-path, NUL/ADS, UNC, and Windows device-name protections.
    pub fn with_host_full_access(mut self, enabled: bool) -> Self {
        self.host_full_access = enabled;
        self
    }

    pub fn host_full_access(&self) -> bool {
        self.host_full_access
    }

    pub fn extra_write_roots(&self) -> &[PathBuf] {
        &self.extra_write_roots
    }

    /// Whether the canonical workspace root directly hosts a `.git` directory or worktree pointer
    /// (cached once during blocking initialization so `tools@1::list` never blocks async workers).
    pub fn is_git_root(&self) -> bool {
        self.is_git_root
    }

    /// Attach additional caller-configured deny patterns (`extra_deny_paths`) onto this sandbox's
    /// [`SensitivePathPolicy`].
    pub fn with_extra_deny_paths(mut self, extra_deny_paths: Vec<String>) -> Self {
        self.sensitive_policy = SensitivePathPolicy::with_extra_deny_paths(extra_deny_paths);
        self
    }

    pub fn sensitive_policy(&self) -> &SensitivePathPolicy {
        &self.sensitive_policy
    }

    /// Returns `true` if `rel` matches built-in sensitive path rules or configured `extra_deny_paths`.
    pub fn is_sensitive_rel(&self, rel: &str) -> bool {
        self.sensitive_policy.is_sensitive(rel)
    }

    /// Returns `true` if `canonical_path` (checked relative to its owning sandbox root, and also
    /// lexically with verbatim `\\?\` stripped when residing under an `extra_read_root`) matches
    /// this sandbox's [`SensitivePathPolicy`].
    pub fn is_sensitive_canonical(&self, canonical_path: &Path) -> bool {
        let own_rel = self.rel_to_owning_root(canonical_path);
        if !own_rel.is_empty() && self.sensitive_policy.is_sensitive(&own_rel) {
            return true;
        }
        if !canonical_path.starts_with(&self.canonical_root) {
            let stripped = elfin_fs::strip_verbatim_prefix(canonical_path);
            return self
                .sensitive_policy
                .is_sensitive(&stripped.to_string_lossy());
        }
        false
    }

    fn ensure_not_sensitive(
        &self,
        raw: &str,
        candidate: &Path,
        resolved: &Path,
    ) -> ToolsResult<()> {
        let cand_rel = self.rel_to_owning_root(candidate);
        if (!cand_rel.is_empty() && self.sensitive_policy.is_sensitive(&cand_rel))
            || self.is_sensitive_canonical(resolved)
        {
            return Err(ToolsError::SandboxViolation(format!(
                "access to protected path `{raw}` is blocked by sensitive-file policy"
            )));
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn extra_read_roots(&self) -> &[PathBuf] {
        &self.extra_read_roots
    }

    /// Returns the owning sandbox root (`workspace_root`, an `extra_write_root`, or an
    /// `extra_read_root`) containing `canonical_path`, if any.
    pub fn owning_root_for(&self, canonical_path: &Path) -> Option<&Path> {
        if canonical_path.starts_with(&self.canonical_root) {
            return Some(self.canonical_root.as_path());
        }
        if let Some(root) = self
            .extra_write_roots
            .iter()
            .find(|r| canonical_path.starts_with(r))
        {
            return Some(root.as_path());
        }
        self.extra_read_roots
            .iter()
            .find(|r| canonical_path.starts_with(r))
            .map(PathBuf::as_path)
    }

    /// Returns `true` if `canonical_path` is writable (inside `workspace_root`, an
    /// `extra_write_root`, or any non-sensitive host path under `host_full_access`).
    pub fn is_writable_canonical(&self, canonical_path: &Path) -> bool {
        self.host_full_access
            || canonical_path.starts_with(&self.canonical_root)
            || self
                .extra_write_roots
                .iter()
                .any(|r| canonical_path.starts_with(r))
    }

    /// Returns `true` if `canonical_path` resides inside `workspace_root`, any configured extra
    /// root, or any host path when `host_full_access` is active.
    pub fn is_readable_canonical(&self, canonical_path: &Path) -> bool {
        self.host_full_access || self.owning_root_for(canonical_path).is_some()
    }

    /// Return a `/` path relative to whichever sandbox root (`workspace_root` or an
    /// `extra_read_root`) owns `canonical_path` (empty string at the root itself), used for
    /// `.gitignore` rule matching inside any readable root.
    pub fn rel_to_owning_root(&self, canonical_path: &Path) -> String {
        let Some(root) = self.owning_root_for(canonical_path) else {
            return String::new();
        };
        match canonical_path.strip_prefix(root) {
            Ok(rel) if rel.as_os_str().is_empty() => String::new(),
            Ok(rel) => slash_components(rel),
            Err(_) => String::new(),
        }
    }

    /// Resolve an existing file or directory path for **read-only** tools (`read_file`,
    /// `read_image`, `list_dir`, `search_files`), allowing paths inside `workspace_root` or any
    /// explicitly configured `extra_read_roots` while blocking traversal/symlink escapes and
    /// sensitive paths.
    pub fn resolve_existing_for_read(&self, raw: &str) -> ToolsResult<PathBuf> {
        let candidate = self.prepare_candidate(raw, true)?;
        let canonical = canonicalize(&candidate)
            .map_err(|e| ToolsError::Io(format!("cannot access `{raw}`: {e}")))?;
        if !self.is_readable_canonical(&canonical) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}` (not in workspace or extra_read_roots)",
                self.canonical_root.display()
            )));
        }
        self.ensure_not_sensitive(raw, &candidate, &canonical)?;
        Ok(canonical)
    }

    /// Resolve an existing file or directory path strictly inside `workspace_root` or any
    /// configured `extra_write_roots` (or anywhere non-sensitive under `host_full_access`).
    pub fn resolve_existing(&self, raw: &str) -> ToolsResult<PathBuf> {
        let candidate = self.prepare_candidate(raw, false)?;
        let canonical = canonicalize(&candidate)
            .map_err(|e| ToolsError::Io(format!("cannot access `{raw}`: {e}")))?;
        if !self.is_writable_canonical(&canonical) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            )));
        }
        self.ensure_not_sensitive(raw, &candidate, &canonical)?;
        Ok(canonical)
    }

    /// Resolve a path intended for writing/creating a file:
    /// - If the target already exists (including as a symlink), verifies its canonical target
    ///   stays inside `workspace_root`;
    /// - If the target does not exist yet, canonicalizes the nearest existing ancestor directory,
    ///   verifies it stays inside `workspace_root`, and requires all remaining segments to be
    ///   plain `Component::Normal` segments (rejecting `..` and symlink-parent escapes).
    pub fn resolve_for_write(&self, raw: &str) -> ToolsResult<PathBuf> {
        let candidate = self.prepare_candidate(raw, false)?;
        if candidate.exists() || candidate.symlink_metadata().is_ok() {
            return self.resolve_existing(raw);
        }

        let mut pending: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = candidate.as_path();
        loop {
            if cur.exists() || cur.symlink_metadata().is_ok() {
                let ancestor_canon = canonicalize(cur).map_err(|e| {
                    ToolsError::Io(format!("cannot access ancestor of `{raw}`: {e}"))
                })?;
                if !self.is_writable_canonical(&ancestor_canon) {
                    return Err(ToolsError::SandboxViolation(format!(
                        "path `{raw}` escapes workspace sandbox `{}`",
                        self.canonical_root.display()
                    )));
                }
                if !ancestor_canon.is_dir() {
                    return Err(ToolsError::BadRequest(format!(
                        "parent of `{raw}` is not a directory"
                    )));
                }
                let mut resolved = ancestor_canon;
                for seg in pending.into_iter().rev() {
                    resolved.push(seg);
                }
                self.ensure_not_sensitive(raw, &candidate, &resolved)?;
                return Ok(resolved);
            }
            let name = cur.file_name().ok_or_else(|| {
                ToolsError::SandboxViolation(format!(
                    "path `{raw}` escapes workspace sandbox `{}`",
                    self.canonical_root.display()
                ))
            })?;
            pending.push(name.to_os_string());
            cur = cur.parent().ok_or_else(|| {
                ToolsError::SandboxViolation(format!(
                    "path `{raw}` escapes workspace sandbox `{}`",
                    self.canonical_root.display()
                ))
            })?;
        }
    }

    /// Resolve a path intended for deletion WITHOUT following a final symlink:
    /// canonicalizes the parent directory, verifies it stays inside `workspace_root`, and requires
    /// the final component to be a plain `Component::Normal` segment so symlinks are unlinked
    /// directly without ever deleting their targets.
    pub fn resolve_for_delete(&self, raw: &str) -> ToolsResult<PathBuf> {
        let candidate = self.prepare_candidate(raw, false)?;
        let Some(file_name) = candidate.file_name() else {
            return Err(ToolsError::BadRequest(
                "cannot delete workspace root".to_string(),
            ));
        };
        if !matches!(
            candidate.components().next_back(),
            Some(Component::Normal(_))
        ) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` cannot be deleted safely"
            )));
        }
        let parent = candidate.parent().ok_or_else(|| {
            ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            ))
        })?;
        let parent_canon = canonicalize(parent)
            .map_err(|e| ToolsError::Io(format!("cannot access parent of `{raw}`: {e}")))?;
        if !self.is_writable_canonical(&parent_canon) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            )));
        }
        let target = parent_canon.join(file_name);
        self.ensure_not_sensitive(raw, &candidate, &target)?;
        Ok(target)
    }

    /// Format a canonical in-sandbox path as a clean `/` relative path for workspace files, or
    /// as a clean `/` absolute path (without Windows `\\?\` prefix) for `extra_read_roots`.
    pub fn display_rel(&self, canonical_path: &Path) -> String {
        match canonical_path.strip_prefix(&self.canonical_root) {
            Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
            Ok(rel) => slash_components(rel),
            Err(_) => {
                let raw = canonical_path.to_string_lossy();
                elfin_fs::strip_verbatim_prefix_str(&raw).replace('\\', "/")
            }
        }
    }

    fn prepare_candidate(&self, raw: &str, allow_extra_read: bool) -> ToolsResult<PathBuf> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ToolsError::BadRequest("path must be non-empty".to_string()));
        }
        if trimmed.contains('\0') {
            return Err(ToolsError::BadRequest(
                "path must not contain NUL bytes".to_string(),
            ));
        }
        let slash_norm = trimmed.replace('/', "\\");
        if slash_norm.starts_with(r"\\.\")
            || slash_norm.starts_with(r"\\?\")
            || slash_norm.starts_with(r"\??\")
        {
            return Err(ToolsError::SandboxViolation(format!(
                "device or verbatim path `{raw}` is not allowed"
            )));
        }
        if slash_norm.starts_with(r"\\") {
            return Err(ToolsError::SandboxViolation(format!(
                "UNC or network path `{raw}` is not allowed"
            )));
        }
        let p = Path::new(trimmed);
        for comp in p.components() {
            if let Component::Prefix(prefix) = comp {
                match prefix.kind() {
                    Prefix::Disk(_) => {}
                    Prefix::UNC(..)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::DeviceNS(..)
                    | Prefix::Verbatim(..)
                    | Prefix::VerbatimDisk(_) => {
                        return Err(ToolsError::SandboxViolation(format!(
                            "UNC, device, or verbatim prefix in path `{raw}` is not allowed"
                        )));
                    }
                }
            }
        }
        if !p.is_absolute()
            && p.components()
                .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
        {
            return Err(ToolsError::SandboxViolation(format!(
                "ambiguous drive-relative path `{raw}` is not allowed"
            )));
        }
        if cfg!(windows)
            && p.components().any(|c| match c {
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    has_ntfs_ads_colon(&s) || is_windows_reserved_device_name(&s)
                }
                _ => false,
            })
        {
            return Err(ToolsError::SandboxViolation(format!(
                "reserved device name or NTFS alternate data stream in path `{raw}` is not allowed"
            )));
        }
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.canonical_root.join(p)
        };
        let normalized = normalize_lexical(&joined);
        let within_allowed = self.host_full_access
            || lexical_within_root(&normalized, &self.canonical_root)
            || self
                .extra_write_roots
                .iter()
                .any(|r| lexical_within_root(&normalized, r))
            || (allow_extra_read
                && self
                    .extra_read_roots
                    .iter()
                    .any(|r| lexical_within_root(&normalized, r)));
        if !within_allowed {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            )));
        }
        Ok(normalized)
    }
}

/// Lexically verify that `candidate` stays inside `canonical_root` BEFORE any filesystem
/// syscall (`canonicalize`, `exists`, `symlink_metadata`), comparing disk prefixes uniformly
/// across `Disk` and `VerbatimDisk` on Windows.
fn lexical_within_root(candidate: &Path, canonical_root: &Path) -> bool {
    #[derive(PartialEq, Eq)]
    enum NormComp<'a> {
        Disk(u8),
        Root,
        Normal(std::borrow::Cow<'a, str>),
        Other(&'a std::ffi::OsStr),
    }

    fn norm<'a>(c: Component<'a>) -> NormComp<'a> {
        match c {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => NormComp::Disk(d.to_ascii_uppercase()),
                _ => NormComp::Other(c.as_os_str()),
            },
            Component::RootDir => NormComp::Root,
            Component::Normal(s) => {
                if cfg!(windows) {
                    NormComp::Normal(std::borrow::Cow::Owned(
                        s.to_string_lossy().to_ascii_lowercase(),
                    ))
                } else {
                    NormComp::Other(s)
                }
            }
            other => NormComp::Other(other.as_os_str()),
        }
    }

    let root_comps: Vec<NormComp<'_>> = canonical_root.components().map(norm).collect();
    let cand_comps: Vec<NormComp<'_>> = candidate.components().map(norm).collect();
    cand_comps.len() >= root_comps.len() && cand_comps[..root_comps.len()] == root_comps[..]
}

/// Lexically collapse `.` and `..` without touching the filesystem so nonexistent create paths
/// like `sub/../a.txt` resolve cleanly while `../../outside.txt` escapes before canonical check.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_blocks_parent_traversal_and_resolves_nested_create() {
        let base = elfin_fs::strip_verbatim_prefix(&std::env::temp_dir().canonicalize().unwrap())
            .join(format!("corin_sandbox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("sub").join("hello.txt"), "hi").unwrap();

        let sb = WorkspaceSandbox::new(&base).unwrap();
        let ok = sb.resolve_existing("sub/hello.txt").unwrap();
        assert_eq!(sb.display_rel(&ok), "sub/hello.txt");

        let new_file = sb.resolve_for_write("sub/deep/new.txt").unwrap();
        assert_eq!(sb.display_rel(&new_file), "sub/deep/new.txt");

        assert!(sb.resolve_existing("../outside.txt").is_err());
        assert!(sb.resolve_for_write("../../escape.txt").is_err());
        assert!(sb.resolve_existing("a\0b").is_err());

        for unc in [
            r"\\attacker.example\share\secret.txt",
            "//attacker.example/share/secret.txt",
            r"\\?\UNC\attacker.example\share\secret.txt",
        ] {
            assert!(
                matches!(
                    sb.resolve_existing(unc),
                    Err(ToolsError::SandboxViolation(_))
                ),
                "UNC path `{unc}` must be rejected with SandboxViolation before fs access"
            );
            assert!(
                matches!(
                    sb.resolve_for_write(unc),
                    Err(ToolsError::SandboxViolation(_))
                ),
                "UNC write path `{unc}` must be rejected with SandboxViolation before fs access"
            );
        }

        for bad in [
            "src/foo.rs:hidden",
            "CONIN$",
            "CONOUT$",
            "COM0",
            "LPT0",
            "COM\u{00B2}.txt",
            "CON .txt",
            "NUL .rs",
            "AUX  .log",
            "COM1 .txt",
        ] {
            if cfg!(windows) {
                assert!(
                    matches!(
                        sb.resolve_for_write(bad),
                        Err(ToolsError::SandboxViolation(_))
                    ),
                    "NTFS ADS / reserved device `{bad}` must be rejected"
                );
            }
        }
        for dev in [
            "CON .txt",
            "NUL .rs",
            "AUX  .log",
            "COM1 .txt",
            "LPT9 .rs",
            "CONIN$ .txt",
            "con.",
        ] {
            assert!(
                is_windows_reserved_device_name(dev),
                "`{dev}` must be recognized as a Windows reserved device name"
            );
        }
        for ok_name in ["console.rs", "normal.txt", "my_con.rs", "null_check.py"] {
            assert!(
                !is_windows_reserved_device_name(ok_name),
                "`{ok_name}` must NOT be flagged as a Windows reserved device name"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn extra_write_roots_and_host_full_access_preserve_sensitive_and_device_guards() {
        let base = elfin_fs::strip_verbatim_prefix(&std::env::temp_dir().canonicalize().unwrap())
            .join(format!("corin_sandbox_full_test_{}", std::process::id()));
        let ws = base.join("ws");
        let cache = base.join("cache");
        let sibling = base.join("sibling");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join("note.txt"), "hello").unwrap();
        std::fs::write(sibling.join(".env"), "SECRET=1").unwrap();

        // 1. extra_write_roots allows writing/reading/deleting inside `cache`, blocks `sibling`.
        let sb_write =
            WorkspaceSandbox::with_roots(&ws, &[], &[cache.to_string_lossy().into_owned()], false)
                .unwrap();
        let cache_out = sb_write
            .resolve_for_write(&cache.join("artifact.bin").to_string_lossy())
            .expect("extra_write_root allows write");
        assert!(cache_out.ends_with("artifact.bin"));
        assert!(
            sb_write
                .resolve_existing_for_read(&sibling.join("note.txt").to_string_lossy())
                .is_err(),
            "ungranted sibling dir must stay blocked"
        );

        // 2. host_full_access allows non-sensitive host paths, still blocks `.env` & UNC.
        let sb_full = sb_write.with_host_full_access(true);
        let ok_note = sb_full
            .resolve_existing_for_read(&sibling.join("note.txt").to_string_lossy())
            .expect("host_full_access allows sibling read");
        assert!(ok_note.ends_with("note.txt"));
        let ok_write = sb_full
            .resolve_for_write(&sibling.join("new.txt").to_string_lossy())
            .expect("host_full_access allows sibling write");
        assert!(ok_write.ends_with("new.txt"));
        assert!(
            matches!(
                sb_full.resolve_existing_for_read(&sibling.join(".env").to_string_lossy()),
                Err(ToolsError::SandboxViolation(_))
            ),
            "host_full_access must still block `.env`"
        );
        assert!(
            matches!(
                sb_full.resolve_existing(r"\\attacker.example\share\file.txt"),
                Err(ToolsError::SandboxViolation(_))
            ),
            "host_full_access must still block UNC paths"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
