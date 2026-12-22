//! Fail-closed full-tree SHA-256 project skill trust store (`~/.elfin/skill_trust.json`).
//!
//! Hardened against trust-boundary bypasses:
//! - Walks every intermediate path component from `workspace_root` down to `.elfin/skills` and
//!   `.agents/skills`, rejecting any POSIX symlink or Windows NTFS junction (`is_reparse_link`);
//! - Fails **closed** (`Err`) whenever `MAX_WALK_DEPTH`, `MAX_TREE_FILES`, `MAX_FILE_BYTES`,
//!   `MAX_TREE_TOTAL_BYTES`, or any `stat`/`read_dir` error is encountered (never returns a
//!   partial SHA-256 covering only a subset of project skill files);
//! - Propagates `&CancelToken` through directory walks, chunked SHA-256 hashing, and OS lock waits;
//! - Length-frames path components in the tree hash (eliminating POSIX `a\b` vs `a/b` collisions);
//! - Returns per-file verified hashes so `load()` / `read_resource()` cross-check the exact single
//!   opened file handle against the verified tree digest (closing TOCTOU swaps).

use crate::security::{digest_to_hex, MAX_SKILL_HASH_FILE_BYTES};
use corin::core::CancelToken;
use elfin_fs::{
    atomic_write_bytes, canonical_stays_within_root, create_private_dir_all, is_reparse_link,
    sidecar_lock_path, strip_prefix_platform, strip_verbatim_prefix, AtomicWriteOptions,
    FileLockGuard, Sha256,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const TRUST_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const TRUST_FILE_VERSION: u32 = 1;
pub const MAX_WALK_DEPTH: usize = 8;
pub const MAX_TREE_FILES: usize = 4_096;
pub const MAX_TREE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillTrustFile {
    version: u32,
    /// Canonical workspace root -> deterministic SHA-256 hex digest of the project's skill trees.
    #[serde(default)]
    projects: BTreeMap<String, String>,
}

/// Deterministic project skill tree digest summary plus verified per-file hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectTreeDigest {
    pub sha256: Option<String>,
    pub file_count: usize,
    /// Canonical normalized file path -> verified SHA-256 hex digest for TOCTOU cross-checking
    /// and avoiding double-hashing during discovery.
    pub file_hashes: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

/// Normalize a workspace root path for stable cross-launch trust lookups.
pub fn normalize_workspace_key(path: &Path) -> String {
    let resolved = match std::fs::canonicalize(path) {
        Ok(canon) => strip_verbatim_prefix(&canon),
        Err(_) => path.to_path_buf(),
    };
    let s = resolved.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

/// Normalize a canonical file path for exact cross-checking against [`ProjectTreeDigest::file_hashes`].
pub fn normalize_file_key(path: &Path) -> String {
    let stripped = strip_verbatim_prefix(path);
    let s = stripped.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

/// Walk from `workspace_root` down to `project_root` (e.g. `.elfin/skills`) rejecting any POSIX
/// symlink or Windows NTFS junction on intermediate or leaf components and verifying canonical
/// containment inside `workspace_root`.
///
/// Returns `Ok(None)` if an intermediate or leaf directory simply does not exist or is not a dir.
pub fn validate_project_root_no_reparse(
    workspace_root: &Path,
    project_root: &Path,
) -> Result<Option<PathBuf>, String> {
    let canon_ws = std::fs::canonicalize(workspace_root)
        .map(|p| strip_verbatim_prefix(&p))
        .map_err(|e| {
            format!(
                "cannot canonicalize workspace root `{}`: {e}",
                workspace_root.display()
            )
        })?;

    let rel = strip_prefix_platform(project_root, workspace_root)
        .or_else(|| strip_prefix_platform(project_root, &canon_ws))
        .ok_or_else(|| {
            format!(
                "project skill root `{}` is outside workspace `{}`",
                project_root.display(),
                workspace_root.display()
            )
        })?;

    let mut cur = canon_ws.clone();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(format!(
                "project skill root `{}` contains non-normal component",
                project_root.display()
            ));
        };
        cur.push(seg);
        let meta = match std::fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "cannot inspect project skill path `{}`: {e}",
                    cur.display()
                ));
            }
        };
        if is_reparse_link(&cur, &meta) {
            return Err(format!(
                "refused symlink or junction on project skill path `{}`",
                cur.display()
            ));
        }
        if !meta.is_dir() {
            return Ok(None);
        }
    }

    if !canonical_stays_within_root(&canon_ws, &cur) {
        return Err(format!(
            "project skill root `{}` escapes workspace `{}`",
            project_root.display(),
            canon_ws.display()
        ));
    }

    let canon_leaf = std::fs::canonicalize(&cur)
        .map(|p| strip_verbatim_prefix(&p))
        .map_err(|e| {
            format!(
                "cannot canonicalize project skill root `{}`: {e}",
                cur.display()
            )
        })?;
    if !canonical_stays_within_root(&canon_ws, &canon_leaf) {
        return Err(format!(
            "canonical project skill root `{}` escapes workspace `{}`",
            canon_leaf.display(),
            canon_ws.display()
        ));
    }
    Ok(Some(canon_leaf))
}

/// Compute a single deterministic SHA-256 digest over all regular files inside a single skill
/// directory (failing closed on depth/file/byte caps, stat errors, or cancellation).
pub fn compute_skill_dir_sha256(
    skill_dir: &Path,
    cancel: &CancelToken,
) -> Result<(String, Vec<String>), String> {
    let mut entries: Vec<(Vec<Vec<u8>>, PathBuf)> = Vec::new();
    let mut warnings = Vec::new();
    collect_regular_files_fail_closed(
        skill_dir,
        skill_dir,
        0,
        cancel,
        &mut entries,
        &mut warnings,
    )?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    for (rel_parts, abs) in &entries {
        let (file_sha, file_bytes) =
            hash_file_bounded_with_cancel(abs, MAX_SKILL_HASH_FILE_BYTES, cancel)?;
        total_bytes = total_bytes.saturating_add(file_bytes);
        if total_bytes > MAX_TREE_TOTAL_BYTES {
            return Err(format!(
                "skill directory `{}` exceeded maximum hash byte budget ({MAX_TREE_TOTAL_BYTES} bytes)",
                skill_dir.display()
            ));
        }
        update_framed_entry(&mut hasher, rel_parts, &file_sha);
    }
    Ok((digest_to_hex(hasher.finalize()), warnings))
}

/// Compute a deterministic SHA-256 digest over a single skill directory using pre-verified file
/// hashes from [`ProjectTreeDigest::file_hashes`] (avoiding double-hashing project skills).
pub fn compute_skill_dir_sha256_from_map(
    skill_dir: &Path,
    file_hashes: &BTreeMap<String, String>,
    cancel: &CancelToken,
) -> Result<(String, Vec<String>), String> {
    let mut entries: Vec<(Vec<Vec<u8>>, PathBuf)> = Vec::new();
    let mut warnings = Vec::new();
    collect_regular_files_fail_closed(
        skill_dir,
        skill_dir,
        0,
        cancel,
        &mut entries,
        &mut warnings,
    )?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    for (rel_parts, abs) in &entries {
        if cancel.is_cancelled() {
            return Err("skill hashing cancelled".to_string());
        }
        let canon = std::fs::canonicalize(abs)
            .map(|p| strip_verbatim_prefix(&p))
            .map_err(|e| format!("cannot canonicalize `{}`: {e}", abs.display()))?;
        let key = normalize_file_key(&canon);
        let file_sha = file_hashes.get(&key).ok_or_else(|| {
            format!(
                "project skill file `{}` was not covered by verified project tree hash",
                abs.display()
            )
        })?;
        update_framed_entry(&mut hasher, rel_parts, file_sha);
    }
    Ok((digest_to_hex(hasher.finalize()), warnings))
}

/// Compute a fail-closed deterministic SHA-256 digest over ALL regular files across the project's
/// skill roots (`<workspace>/.elfin/skills` and `<workspace>/.agents/skills`).
///
/// Fails closed (`Err`) on intermediate symlinks/junctions, depth exceeding `MAX_WALK_DEPTH`,
/// file count exceeding `MAX_TREE_FILES`, per-file/total byte caps, `stat`/`read_dir` errors, or
/// cancellation. Returns `sha256 = None` only when no project skill files exist.
pub fn compute_project_tree_sha256(
    workspace_root: &Path,
    project_roots: &[PathBuf],
    cancel: &CancelToken,
) -> Result<ProjectTreeDigest, String> {
    let mut labeled_entries: Vec<(Vec<Vec<u8>>, PathBuf)> = Vec::new();
    let mut warnings = Vec::new();

    for (root_idx, root) in project_roots.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err("project skill hashing cancelled".to_string());
        }
        let Some(canon_root) = validate_project_root_no_reparse(workspace_root, root)? else {
            continue;
        };
        let mut local_entries = Vec::new();
        collect_regular_files_fail_closed(
            &canon_root,
            &canon_root,
            0,
            cancel,
            &mut local_entries,
            &mut warnings,
        )?;
        let prefix = format!("root{root_idx}").into_bytes();
        for (mut rel_parts, abs) in local_entries {
            if labeled_entries.len() >= MAX_TREE_FILES {
                return Err(format!(
                    "project skill tree exceeded maximum file limit ({MAX_TREE_FILES}); refusing partial trust hash"
                ));
            }
            let mut full_parts = Vec::with_capacity(rel_parts.len() + 1);
            full_parts.push(prefix.clone());
            full_parts.append(&mut rel_parts);
            labeled_entries.push((full_parts, abs));
        }
    }

    if labeled_entries.is_empty() {
        return Ok(ProjectTreeDigest {
            sha256: None,
            file_count: 0,
            file_hashes: BTreeMap::new(),
            warnings,
        });
    }

    labeled_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    let mut file_hashes = BTreeMap::new();
    let mut total_bytes = 0u64;

    for (key_parts, abs) in &labeled_entries {
        let (file_sha, file_bytes) =
            hash_file_bounded_with_cancel(abs, MAX_SKILL_HASH_FILE_BYTES, cancel)?;
        total_bytes = total_bytes.saturating_add(file_bytes);
        if total_bytes > MAX_TREE_TOTAL_BYTES {
            return Err(format!(
                "project skill tree exceeded maximum hash byte budget ({MAX_TREE_TOTAL_BYTES} bytes); refusing partial trust hash"
            ));
        }
        let canon = std::fs::canonicalize(abs)
            .map(|p| strip_verbatim_prefix(&p))
            .map_err(|e| {
                format!(
                    "failed to canonicalize project skill file `{}`: {e}",
                    abs.display()
                )
            })?;
        file_hashes.insert(normalize_file_key(&canon), file_sha.clone());
        update_framed_entry(&mut hasher, key_parts, &file_sha);
    }

    Ok(ProjectTreeDigest {
        sha256: Some(digest_to_hex(hasher.finalize())),
        file_count: labeled_entries.len(),
        file_hashes,
        warnings,
    })
}

fn update_framed_entry(hasher: &mut Sha256, rel_parts: &[Vec<u8>], file_sha: &str) {
    hasher.update(&(rel_parts.len() as u64).to_le_bytes());
    for part in rel_parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.update(b"\0");
    hasher.update(file_sha.as_bytes());
    hasher.update(b"\n");
}

fn path_components_bytes(rel: &Path) -> Result<Vec<Vec<u8>>, String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(format!(
                "unexpected non-normal path component in `{}`",
                rel.display()
            ));
        };
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            parts.push(seg.as_bytes().to_vec());
        }
        #[cfg(not(unix))]
        {
            // On Windows, encode UTF-16 code units as little-endian bytes so distinct paths are
            // unambiguously represented without lossy replacement collisions.
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                let mut bytes = Vec::new();
                for unit in seg.encode_wide() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
                parts.push(bytes);
            }
            #[cfg(not(windows))]
            {
                parts.push(seg.to_string_lossy().into_owned().into_bytes());
            }
        }
    }
    Ok(parts)
}

fn hash_file_bounded_with_cancel(
    path: &Path,
    max_bytes: u64,
    cancel: &CancelToken,
) -> Result<(String, u64), String> {
    if cancel.is_cancelled() {
        return Err("skill hashing cancelled".to_string());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat skill file `{}`: {e}", path.display()))?;
    if is_reparse_link(path, &meta) || !meta.is_file() {
        return Err(format!(
            "refused non-regular or symlinked skill file `{}` during hashing",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "skill file `{}` exceeds maximum hashable size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("failed to open skill file `{}`: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to fstat skill file `{}`: {e}", path.display()))?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return Err(format!(
            "skill file `{}` is not a bounded regular file",
            path.display()
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err("skill hashing cancelled".to_string());
        }
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read skill file `{}`: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!(
                "skill file `{}` exceeded maximum hashable size ({max_bytes} bytes) while reading",
                path.display()
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((digest_to_hex(hasher.finalize()), total))
}

fn collect_regular_files_fail_closed(
    root: &Path,
    dir: &Path,
    depth: usize,
    cancel: &CancelToken,
    out: &mut Vec<(Vec<Vec<u8>>, PathBuf)>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if cancel.is_cancelled() {
        return Err("skill directory scan cancelled".to_string());
    }
    if depth > MAX_WALK_DEPTH {
        return Err(format!(
            "skill directory `{}` exceeded maximum walk depth ({MAX_WALK_DEPTH}); refusing partial hash",
            dir.display()
        ));
    }
    let read_dir = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read skill directory `{}`: {e}", dir.display()))?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry =
            entry.map_err(|e| format!("failed to read entry in `{}`: {e}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        if cancel.is_cancelled() {
            return Err("skill directory scan cancelled".to_string());
        }
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if is_reparse_link(&path, &meta) {
            warnings.push(format!(
                "ignored symlink or junction inside skill tree: `{}`",
                path.display()
            ));
            continue;
        }
        if meta.is_dir() {
            collect_regular_files_fail_closed(root, &path, depth + 1, cancel, out, warnings)?;
        } else if meta.is_file() {
            if out.len() >= MAX_TREE_FILES {
                return Err(format!(
                    "skill tree `{}` exceeded maximum file cap ({MAX_TREE_FILES}); refusing partial hash",
                    root.display()
                ));
            }
            let rel = strip_prefix_platform(&path, root).ok_or_else(|| {
                format!(
                    "skill file `{}` escaped root `{}` during scan",
                    path.display(),
                    root.display()
                )
            })?;
            let parts = path_components_bytes(&rel)?;
            out.push((parts, path));
        }
    }
    Ok(())
}

fn read_trust_file(path: &Path) -> Result<SkillTrustFile, String> {
    let mut last_err = None;
    for attempt in 0..5 {
        match std::fs::read(path) {
            Ok(bytes) => {
                let parsed: SkillTrustFile = serde_json::from_slice(&bytes).map_err(|e| {
                    format!(
                        "refusing to overwrite corrupt skill trust store `{}`: {e}",
                        path.display()
                    )
                })?;
                if parsed.version != TRUST_FILE_VERSION {
                    return Err(format!(
                        "unsupported skill trust store version {} in `{}` (expected {TRUST_FILE_VERSION})",
                        parsed.version,
                        path.display()
                    ));
                }
                return Ok(parsed);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SkillTrustFile {
                    version: TRUST_FILE_VERSION,
                    projects: BTreeMap::new(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(format!(
                    "failed to read skill trust store `{}`: {e}",
                    path.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to read skill trust store `{}`: {}",
        path.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "transient sharing conflict".to_string())
    ))
}

fn write_trust_file(path: &Path, data: &SkillTrustFile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)
            .map_err(|e| format!("failed to create trust dir `{}`: {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(data)
        .map_err(|e| format!("failed to serialize skill trust store: {e}"))?;
    atomic_write_bytes(path, &bytes, AtomicWriteOptions::durable()).map_err(|e| {
        format!(
            "failed to write skill trust store `{}`: {e}",
            path.display()
        )
    })
}

fn with_trust_lock<T>(
    trust_path: &Path,
    cancel: &CancelToken,
    op: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    if cancel.is_cancelled() {
        return Err("trust store operation cancelled".to_string());
    }
    if let Some(parent) = trust_path.parent() {
        create_private_dir_all(parent)
            .map_err(|e| format!("failed to create trust dir `{}`: {e}", parent.display()))?;
    }
    let lock_path = sidecar_lock_path(trust_path);
    let _guard =
        FileLockGuard::acquire_blocking(&lock_path, TRUST_LOCK_TIMEOUT, || cancel.is_cancelled())
            .map_err(|e| {
            format!(
                "failed to lock skill trust store `{}`: {e}",
                lock_path.display()
            )
        })?;
    if cancel.is_cancelled() {
        return Err("trust store operation cancelled".to_string());
    }
    op()
}

/// Check whether `sha256` matches the explicitly persisted digest for `workspace_root`.
pub fn check_project_trust(
    trust_path: &Path,
    workspace_root: &Path,
    sha256: &str,
) -> (bool, Option<String>) {
    let data = match read_trust_file(trust_path) {
        Ok(d) => d,
        Err(err) => return (false, Some(err)),
    };
    let key = normalize_workspace_key(workspace_root);
    let trusted = data.projects.get(&key).is_some_and(|saved| saved == sha256);
    (trusted, None)
}

/// Persist explicit trust for `workspace_root`'s full project skill tree SHA-256 digest.
pub fn grant_project_trust(
    trust_path: &Path,
    workspace_root: &Path,
    sha256: &str,
    cancel: &CancelToken,
) -> Result<(), String> {
    with_trust_lock(trust_path, cancel, || {
        let mut data = read_trust_file(trust_path)?;
        data.version = TRUST_FILE_VERSION;
        let key = normalize_workspace_key(workspace_root);
        data.projects.insert(key, sha256.to_owned());
        write_trust_file(trust_path, &data)
    })
}

/// Revoke persisted trust for `workspace_root`.
pub fn revoke_project_trust(
    trust_path: &Path,
    workspace_root: &Path,
    cancel: &CancelToken,
) -> Result<bool, String> {
    with_trust_lock(trust_path, cancel, || {
        let mut data = read_trust_file(trust_path)?;
        let key = normalize_workspace_key(workspace_root);
        let removed = data.projects.remove(&key).is_some();
        if removed {
            write_trust_file(trust_path, &data)?;
        }
        Ok(removed)
    })
}
