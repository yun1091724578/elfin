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
use std::path::{Component, Path, PathBuf, Prefix};

#[derive(Debug, Clone)]
pub struct WorkspaceSandbox {
    canonical_root: PathBuf,
}

impl WorkspaceSandbox {
    pub fn new(workspace_root: impl AsRef<Path>) -> ToolsResult<Self> {
        let raw = workspace_root.as_ref();
        let canonical = std::fs::canonicalize(raw).map_err(|e| {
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
        Ok(Self {
            canonical_root: canonical,
        })
    }

    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    /// Resolve an existing file or directory path, following symlinks and verifying that the final
    /// canonical path stays inside `workspace_root`.
    pub fn resolve_existing(&self, raw: &str) -> ToolsResult<PathBuf> {
        let candidate = self.prepare_candidate(raw)?;
        let canonical = std::fs::canonicalize(&candidate)
            .map_err(|e| ToolsError::Io(format!("cannot access `{raw}`: {e}")))?;
        if !canonical.starts_with(&self.canonical_root) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            )));
        }
        Ok(canonical)
    }

    /// Resolve a path intended for writing/creating a file:
    /// - If the target already exists (including as a symlink), verifies its canonical target
    ///   stays inside `workspace_root`;
    /// - If the target does not exist yet, canonicalizes the nearest existing ancestor directory,
    ///   verifies it stays inside `workspace_root`, and requires all remaining segments to be
    ///   plain `Component::Normal` segments (rejecting `..` and symlink-parent escapes).
    pub fn resolve_for_write(&self, raw: &str) -> ToolsResult<PathBuf> {
        let candidate = self.prepare_candidate(raw)?;
        if candidate.exists() || candidate.symlink_metadata().is_ok() {
            return self.resolve_existing(raw);
        }

        let mut pending: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = candidate.as_path();
        loop {
            if cur.exists() || cur.symlink_metadata().is_ok() {
                let ancestor_canon = std::fs::canonicalize(cur).map_err(|e| {
                    ToolsError::Io(format!("cannot access ancestor of `{raw}`: {e}"))
                })?;
                if !ancestor_canon.starts_with(&self.canonical_root) {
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
        let candidate = self.prepare_candidate(raw)?;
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
        let parent_canon = std::fs::canonicalize(parent)
            .map_err(|e| ToolsError::Io(format!("cannot access parent of `{raw}`: {e}")))?;
        if !parent_canon.starts_with(&self.canonical_root) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            )));
        }
        Ok(parent_canon.join(file_name))
    }

    /// Format a canonical in-sandbox path as a clean `/` relative path for model consumption.
    pub fn display_rel(&self, canonical_path: &Path) -> String {
        match canonical_path.strip_prefix(&self.canonical_root) {
            Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
            Ok(rel) => rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/"),
            Err(_) => canonical_path.to_string_lossy().replace('\\', "/"),
        }
    }

    fn prepare_candidate(&self, raw: &str) -> ToolsResult<PathBuf> {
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
        if p.components().any(|c| match c {
            Component::Normal(seg) => is_windows_reserved_device_name(&seg.to_string_lossy()),
            _ => false,
        }) {
            return Err(ToolsError::SandboxViolation(format!(
                "reserved device name in path `{raw}` is not allowed"
            )));
        }
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.canonical_root.join(p)
        };
        let normalized = normalize_lexical(&joined);
        if !lexical_within_root(&normalized, &self.canonical_root) {
            return Err(ToolsError::SandboxViolation(format!(
                "path `{raw}` escapes workspace sandbox `{}`",
                self.canonical_root.display()
            )));
        }
        Ok(normalized)
    }
}

fn is_windows_reserved_device_name(component: &str) -> bool {
    let stem = component
        .trim_end_matches([' ', '.'])
        .split('.')
        .next()
        .unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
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
        let base = std::env::temp_dir().join(format!("corin_sandbox_test_{}", std::process::id()));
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

        let _ = std::fs::remove_dir_all(&base);
    }
}
