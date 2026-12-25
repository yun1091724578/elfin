//! Project hook SHA-256 fingerprint trust store (`~/.elfin/hook_trust.json`).
//!
//! Any edit to `<workspace>/.elfin/hooks.json` changes its SHA-256 digest and automatically
//! invalidates prior trust until the user explicitly runs `/hooks trust` again.

use elfin_fs::{
    atomic_write_bytes, create_private_dir_all, sidecar_lock_path, strip_verbatim_prefix,
    AtomicWriteOptions, FileLockGuard,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const TRUST_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct TrustFile {
    version: u32,
    /// Canonical workspace root path -> SHA-256 hex digest of `.elfin/hooks.json`.
    projects: BTreeMap<String, String>,
}

const TRUST_FILE_VERSION: u32 = 1;

/// Normalize a workspace root path string for stable cross-launch trust lookups.
pub fn normalize_workspace_key(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = strip_verbatim_prefix(&canonical)
        .to_string_lossy()
        .replace('\\', "/");
    #[cfg(windows)]
    {
        key.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        key
    }
}

fn read_trust_file_for_write(path: &Path) -> Result<TrustFile, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TrustFile {
                version: TRUST_FILE_VERSION,
                projects: BTreeMap::new(),
            });
        }
        Err(e) => {
            return Err(format!(
                "failed to read hook trust store `{}`: {e}",
                path.display()
            ));
        }
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "refusing to overwrite corrupt hook trust store `{}`: {e}",
            path.display()
        )
    })
}

fn write_trust_file(path: &Path, data: &TrustFile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)
            .map_err(|e| format!("failed to create trust dir `{}`: {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(data)
        .map_err(|e| format!("failed to serialize hook trust store: {e}"))?;
    atomic_write_bytes(path, &bytes, AtomicWriteOptions::default())
        .map_err(|e| format!("failed to write hook trust store `{}`: {e}", path.display()))
}

/// Check whether `sha256` matches the explicitly trusted digest for `workspace_root`, returning
/// an optional diagnostic warning if the trust store exists but cannot be parsed.
pub fn check_project_trust(
    trust_path: &Path,
    workspace_root: &Path,
    sha256: &str,
) -> (bool, Option<String>) {
    let data = match read_trust_file_for_write(trust_path) {
        Ok(d) => d,
        Err(err) => return (false, Some(err)),
    };
    let key = normalize_workspace_key(workspace_root);
    let trusted = data.projects.get(&key).is_some_and(|saved| saved == sha256);
    (trusted, None)
}

/// Check whether `sha256` matches the explicitly trusted digest for `workspace_root`.
pub fn is_project_trusted(trust_path: &Path, workspace_root: &Path, sha256: &str) -> bool {
    check_project_trust(trust_path, workspace_root, sha256).0
}

fn with_trust_lock<T>(
    trust_path: &Path,
    op: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let lock_path = sidecar_lock_path(trust_path);
    let _guard = FileLockGuard::acquire_blocking(&lock_path, TRUST_LOCK_TIMEOUT, || false)
        .map_err(|e| {
            format!(
                "failed to lock hook trust store `{}`: {e}",
                lock_path.display()
            )
        })?;
    op()
}

/// Persist explicit trust for `workspace_root`'s current `.elfin/hooks.json` SHA-256 digest.
pub fn grant_project_trust(
    trust_path: &Path,
    workspace_root: &Path,
    sha256: &str,
) -> Result<(), String> {
    with_trust_lock(trust_path, || {
        let mut data = read_trust_file_for_write(trust_path)?;
        data.version = TRUST_FILE_VERSION;
        let key = normalize_workspace_key(workspace_root);
        data.projects.insert(key, sha256.to_owned());
        write_trust_file(trust_path, &data)
    })
}

/// Revoke any persisted trust entry for `workspace_root`.
pub fn revoke_project_trust(trust_path: &Path, workspace_root: &Path) -> Result<bool, String> {
    with_trust_lock(trust_path, || {
        let mut data = read_trust_file_for_write(trust_path)?;
        let key = normalize_workspace_key(workspace_root);
        let removed = data.projects.remove(&key).is_some();
        if removed {
            write_trust_file(trust_path, &data)?;
        }
        Ok(removed)
    })
}
