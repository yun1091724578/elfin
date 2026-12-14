//! Canonical-path workspace trust registry persisted at `~/.elfin/trust.json`.
//!
//! Uses `elfin-fs` (`FileLockGuard` + `atomic_write_bytes`) for cross-process locked,
//! crash-safe, `0o600`/`0o700` Read-Modify-Write persistence. Fail-closed when no trust file
//! exists or cannot be parsed.

use crate::settings::default_home_elfin_dir;
use elfin_fs::{atomic_write_bytes, strip_verbatim_prefix, AtomicWriteOptions, FileLockGuard};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TRUST_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceTrustStore {
    pub version: u32,
    #[serde(default)]
    pub trusted_paths: Vec<String>,
}

impl Default for WorkspaceTrustStore {
    fn default() -> Self {
        Self {
            version: 1,
            trusted_paths: Vec::new(),
        }
    }
}

fn trust_lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("trust.json"));
    name.push(".lock");
    path.with_file_name(name)
}

pub fn default_trust_path() -> Option<PathBuf> {
    if let Ok(override_path) = std::env::var("ELFIN_TRUST_PATH") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    default_home_elfin_dir().map(|dir| dir.join("trust.json"))
}

/// Canonicalize a workspace path on disk and strip Windows `\\?\` verbatim prefixes so
/// canonical keys stay stable and portable across tools and `PermissionPlugin`.
pub fn canonicalize_workspace_path(workspace: &Path) -> Result<String, String> {
    let canonical = std::fs::canonicalize(workspace)
        .map_err(|e| format!("canonicalize workspace `{}`: {e}", workspace.display()))?;
    Ok(strip_verbatim_prefix(&canonical)
        .to_string_lossy()
        .into_owned())
}

fn normalize_trust_key(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_string()
    } else {
        trimmed
    }
}

pub fn load_trust_store_sync(path: &Path) -> Result<WorkspaceTrustStore, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<WorkspaceTrustStore>(&raw)
            .map_err(|e| format!("failed to parse trust store `{}`: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(WorkspaceTrustStore::default()),
        Err(e) => Err(format!(
            "failed to read trust store `{}`: {e}",
            path.display()
        )),
    }
}

fn save_trust_store_unlocked(path: &Path, store: &WorkspaceTrustStore) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(store)
        .map_err(|e| format!("failed to serialize trust store: {e}"))?;
    json.push('\n');
    atomic_write_bytes(path, json.as_bytes(), AtomicWriteOptions::durable())
        .map_err(|e| format!("failed to replace trust store `{}`: {e}", path.display()))
}

pub fn save_trust_store_sync(path: &Path, store: &WorkspaceTrustStore) -> Result<(), String> {
    let lock_path = trust_lock_path(path);
    let _lock = FileLockGuard::acquire_blocking(&lock_path, TRUST_LOCK_TIMEOUT, || false)
        .map_err(|e| format!("failed to lock trust store `{}`: {e}", path.display()))?;
    save_trust_store_unlocked(path, store)
}

pub fn is_workspace_trusted_in_store(store: &WorkspaceTrustStore, workspace: &Path) -> bool {
    let Ok(canon) = canonicalize_workspace_path(workspace) else {
        return false;
    };
    let target = normalize_trust_key(&canon);
    store.trusted_paths.iter().any(|entry| {
        let norm = normalize_trust_key(entry);
        #[cfg(windows)]
        {
            norm.eq_ignore_ascii_case(&target)
        }
        #[cfg(not(windows))]
        {
            norm == target
        }
    })
}

pub fn is_workspace_trusted_sync(trust_path: Option<&Path>, workspace: &Path) -> bool {
    let Some(path) = trust_path else {
        return false;
    };
    let Ok(store) = load_trust_store_sync(path) else {
        return false;
    };
    is_workspace_trusted_in_store(&store, workspace)
}

pub fn trust_workspace_sync(trust_path: &Path, workspace: &Path) -> Result<String, String> {
    let canon = canonicalize_workspace_path(workspace)?;
    let lock_path = trust_lock_path(trust_path);
    let _lock = FileLockGuard::acquire_blocking(&lock_path, TRUST_LOCK_TIMEOUT, || false)
        .map_err(|e| format!("failed to lock trust store `{}`: {e}", trust_path.display()))?;
    let mut store = load_trust_store_sync(trust_path)?;
    if !is_workspace_trusted_in_store(&store, workspace) {
        store.trusted_paths.push(canon.clone());
        store.trusted_paths.sort();
        store.trusted_paths.dedup();
        save_trust_store_unlocked(trust_path, &store)?;
    }
    Ok(canon)
}

pub fn untrust_workspace_sync(trust_path: &Path, workspace: &Path) -> Result<bool, String> {
    let canon = canonicalize_workspace_path(workspace)?;
    let target = normalize_trust_key(&canon);
    let lock_path = trust_lock_path(trust_path);
    let _lock = FileLockGuard::acquire_blocking(&lock_path, TRUST_LOCK_TIMEOUT, || false)
        .map_err(|e| format!("failed to lock trust store `{}`: {e}", trust_path.display()))?;
    let mut store = load_trust_store_sync(trust_path)?;
    let before = store.trusted_paths.len();
    store.trusted_paths.retain(|entry| {
        let norm = normalize_trust_key(entry);
        #[cfg(windows)]
        {
            !norm.eq_ignore_ascii_case(&target)
        }
        #[cfg(not(windows))]
        {
            norm != target
        }
    });
    let removed = store.trusted_paths.len() != before;
    if removed {
        save_trust_store_unlocked(trust_path, &store)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn workspace_trust_store_canonicalizes_persists_and_fails_closed() {
        let root = std::env::temp_dir().join(format!(
            "elfin_trust_test_{}_{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = root.join("repo");
        let trust_file = root.join("sub").join("trust.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&ws).expect("create repo dir");

        // Fail-closed when trust_path is None or file doesn't exist yet.
        assert!(!is_workspace_trusted_sync(None, &ws));
        assert!(!is_workspace_trusted_sync(Some(&trust_file), &ws));

        let canon = trust_workspace_sync(&trust_file, &ws).expect("trust workspace");
        assert!(
            !canon.starts_with(r"\\?\"),
            "must strip verbatim prefix: {canon}"
        );
        assert!(is_workspace_trusted_sync(Some(&trust_file), &ws));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&trust_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = std::fs::metadata(trust_file.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        // Relative / non-normalized path to the same workspace still matches canonical entry.
        let dot_ws = ws.join(".");
        assert!(is_workspace_trusted_sync(Some(&trust_file), &dot_ws));

        // Corrupt trust file must fail closed.
        let bad_file = root.join("corrupt.json");
        std::fs::write(&bad_file, "{not json").expect("write corrupt");
        assert!(!is_workspace_trusted_sync(Some(&bad_file), &ws));

        assert!(untrust_workspace_sync(&trust_file, &ws).expect("untrust"));
        assert!(!is_workspace_trusted_sync(Some(&trust_file), &ws));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_trust_rmw_preserves_all_entries_without_lost_updates() {
        let root = std::env::temp_dir().join(format!(
            "elfin_trust_rmw_{}_{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ws1 = root.join("repo_a");
        let ws2 = root.join("repo_b");
        std::fs::create_dir_all(&ws1).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        let trust_file = root.join("trust.json");

        let tf1 = trust_file.clone();
        let w1 = ws1.clone();
        let t1 = std::thread::spawn(move || trust_workspace_sync(&tf1, &w1).unwrap());
        let tf2 = trust_file.clone();
        let w2 = ws2.clone();
        let t2 = std::thread::spawn(move || trust_workspace_sync(&tf2, &w2).unwrap());

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(is_workspace_trusted_sync(Some(&trust_file), &ws1));
        assert!(is_workspace_trusted_sync(Some(&trust_file), &ws2));
        let _ = std::fs::remove_dir_all(&root);
    }
}
