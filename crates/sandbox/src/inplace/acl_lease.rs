//! Cross-process OS-locked lease and manifest ledger for persistent host workspace ACLs.
//!
//! Why this exists:
//! - On Windows, the in-place AppContainer sandbox grants explicit NTFS ACEs on the workspace root
//!   and toolchain dirs, and sets `PROTECTED_DACL_SECURITY_INFORMATION` carve-outs on `.git` and
//!   sensitive files (`.env*`, keys, etc.).
//! - Multiple concurrent `elfin` processes targeting the same workspace share a deterministic
//!   per-workspace AppContainer SID. Revoking ACEs unconditionally on the first process's exit
//!   would break live sibling sessions; never revoking them leaves permanent NTFS ACL scars on the
//!   user's repository.
//! - Each active sandbox instance holds an OS exclusive lock (`elfin_fs::FileLockGuard`) on a
//!   per-instance host-private lease file (`<ws_id>.lease.<pid>.<seq>.lock`). The OS kernel
//!   automatically releases that lock on normal exit OR crash (`TerminateProcess`/power loss).
//! - When the last active lease for a workspace exits (or when the user runs `elfin sandbox cleanup`),
//!   the persisted manifest is replayed in safe inheritance order: non-protected root/toolchain ACEs
//!   are revoked FIRST, followed by protected `.git`/sensitive targets restoring
//!   `UNPROTECTED_DACL_SECURITY_INFORMATION` ONLY on paths where Elfin itself originally added it.

use elfin_fs::{atomic_write_bytes, create_private_dir_all, AtomicWriteOptions, FileLockGuard};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const MANIFEST_VERSION: u32 = 1;
/// Bounded wait for the per-workspace ACL coordination lock. Windows NTFS `SetNamedSecurityInfoW`
/// inheritance propagation over large repositories and toolchain roots can take several seconds per
/// open/teardown, so 30s prevents spurious timeouts when multiple `elfin` sessions start or exit
/// concurrently in the same workspace.
const COORD_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
static LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AclManifestEntry {
    pub path: String,
    pub added_dacl_protection: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AclManifest {
    pub version: u32,
    pub workspace: String,
    pub entries: Vec<AclManifestEntry>,
}

/// Host-private directory storing per-workspace coordination locks, live process leases, and
/// ACL rollback manifests (strictly outside the untrusted workspace).
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceAclLeaseStore {
    root: PathBuf,
}

/// Active OS-locked session lease for one in-place workspace sandbox instance.
#[derive(Debug)]
pub(crate) struct WorkspaceAclLease {
    store: WorkspaceAclLeaseStore,
    ws_id: String,
    canonical_workspace: PathBuf,
    lease_path: PathBuf,
    guard: Option<FileLockGuard>,
}

/// Result of attempting to release a lease and claim teardown ownership.
#[derive(Debug)]
pub(crate) enum LeaseReleaseOutcome {
    /// Another live `elfin` process still holds an active lease on this workspace; keep ACLs intact.
    StillInUse,
    /// This was the last live lease; caller owns teardown of the returned manifest entries.
    LastOwner {
        manifest: Option<AclManifest>,
        coord_lock: FileLockGuard,
    },
}

impl WorkspaceAclLeaseStore {
    /// Default host-private ACL lease directory (`<home>/.elfin/sandbox-acls`, or temp fallback).
    #[cfg(windows)]
    pub(crate) fn default_store() -> io::Result<Self> {
        let base = elfin_fs::user_home_dir()
            .map(|h| h.join(".elfin").join("sandbox-acls"))
            .unwrap_or_else(|| std::env::temp_dir().join("elfin-sandbox-acls"));
        Self::for_dir(base)
    }

    pub(crate) fn for_dir(root: PathBuf) -> io::Result<Self> {
        create_private_dir_all(&root)?;
        Ok(Self { root })
    }

    pub(crate) fn coord_lock_path(&self, ws_id: &str) -> PathBuf {
        self.root.join(format!("{ws_id}.coord.lock"))
    }

    pub(crate) fn manifest_path(&self, ws_id: &str) -> PathBuf {
        self.root.join(format!("{ws_id}.manifest.json"))
    }

    fn lease_prefix(ws_id: &str) -> String {
        format!("{ws_id}.lease.")
    }

    pub(crate) fn acquire_coord_lock(&self, ws_id: &str) -> io::Result<FileLockGuard> {
        let path = self.coord_lock_path(ws_id);
        FileLockGuard::acquire_blocking(&path, COORD_LOCK_TIMEOUT, || false).map_err(|err| {
            io::Error::new(
                ErrorKind::TimedOut,
                format!("acquire workspace ACL coordination lock: {err}"),
            )
        })
    }

    /// Acquire a live per-instance exclusive lease file for `ws_id` while holding `_coord`.
    pub(crate) fn acquire_lease(
        &self,
        ws_id: &str,
        canonical_workspace: &Path,
        _coord: &FileLockGuard,
    ) -> io::Result<WorkspaceAclLease> {
        create_private_dir_all(&self.root)?;
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
            let lease_path = self.root.join(format!("{ws_id}.lease.{pid}.{seq}.lock"));
            if let Some(guard) = FileLockGuard::try_acquire(&lease_path)? {
                return Ok(WorkspaceAclLease {
                    store: self.clone(),
                    ws_id: ws_id.to_string(),
                    canonical_workspace: canonical_workspace.to_path_buf(),
                    lease_path,
                    guard: Some(guard),
                });
            }
        }
        Err(io::Error::other(
            "failed to allocate unique workspace ACL lease file",
        ))
    }

    /// Load existing manifest for `ws_id` (caller must hold `coord.lock`).
    pub(crate) fn load_manifest(
        &self,
        ws_id: &str,
        _coord: &FileLockGuard,
    ) -> io::Result<Option<AclManifest>> {
        let path = self.manifest_path(ws_id);
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str::<AclManifest>(&raw)
                .map(Some)
                .or(Ok(None)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Merge newly mutated `(path, added_dacl_protection)` records into the persisted manifest
    /// (caller must hold `coord.lock`). Once a path is recorded with `added_dacl_protection = true`,
    /// subsequent sessions preserve `true` so cleanup always restores original inheritance.
    pub(crate) fn merge_manifest(
        &self,
        ws_id: &str,
        canonical_workspace: &Path,
        mutations: &[(PathBuf, bool)],
        coord: &FileLockGuard,
    ) -> io::Result<()> {
        if mutations.is_empty() {
            return Ok(());
        }
        let mut manifest = self
            .load_manifest(ws_id, coord)?
            .unwrap_or_else(|| AclManifest {
                version: MANIFEST_VERSION,
                workspace: canonical_workspace.to_string_lossy().into_owned(),
                entries: Vec::new(),
            });
        let mut changed = false;
        for (path, added_prot) in mutations {
            let key = path.to_string_lossy().into_owned();
            if let Some(existing) = manifest.entries.iter_mut().find(|e| e.path == key) {
                if *added_prot && !existing.added_dacl_protection {
                    existing.added_dacl_protection = true;
                    changed = true;
                }
            } else {
                manifest.entries.push(AclManifestEntry {
                    path: key,
                    added_dacl_protection: *added_prot,
                });
                changed = true;
            }
        }
        if changed || !self.manifest_path(ws_id).exists() {
            let bytes = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
            atomic_write_bytes(
                &self.manifest_path(ws_id),
                &bytes,
                AtomicWriteOptions::default(),
            )?;
        }
        Ok(())
    }

    /// Remove the persisted manifest after teardown completes (caller must hold `coord.lock`).
    pub(crate) fn clear_manifest(&self, ws_id: &str, _coord: &FileLockGuard) {
        let _ = fs::remove_file(self.manifest_path(ws_id));
    }

    /// Replace the persisted manifest with `entries`, or remove it completely when `entries` is
    /// empty (caller must hold `coord.lock`). Used after partial teardown so failed paths retain
    /// their `added_dacl_protection` flags for a later `elfin sandbox cleanup` retry.
    pub(crate) fn replace_manifest(
        &self,
        ws_id: &str,
        canonical_workspace: &Path,
        entries: &[AclManifestEntry],
        coord: &FileLockGuard,
    ) -> io::Result<()> {
        if entries.is_empty() {
            self.clear_manifest(ws_id, coord);
            return Ok(());
        }
        let manifest = AclManifest {
            version: MANIFEST_VERSION,
            workspace: canonical_workspace.to_string_lossy().into_owned(),
            entries: entries.to_vec(),
        };
        let bytes = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
        atomic_write_bytes(
            &self.manifest_path(ws_id),
            &bytes,
            AtomicWriteOptions::default(),
        )
    }

    /// Probe all `<ws_id>.lease.*.lock` files while holding `coord.lock`.
    /// Removes stale lease files left behind by crashed processes and returns `true` iff at least
    /// one other live OS process holds an active lease lock.
    pub(crate) fn has_active_leases(
        &self,
        ws_id: &str,
        _coord: &FileLockGuard,
    ) -> io::Result<bool> {
        let prefix = Self::lease_prefix(ws_id);
        let Ok(read_dir) = fs::read_dir(&self.root) else {
            return Ok(false);
        };
        let mut active = false;
        for entry in read_dir.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.starts_with(&prefix) || !name_str.ends_with(".lock") {
                continue;
            }
            let path = entry.path();
            match FileLockGuard::try_acquire(&path) {
                Ok(Some(stale_guard)) => {
                    drop(stale_guard);
                    let _ = fs::remove_file(&path);
                }
                Ok(None) => {
                    active = true;
                }
                Err(_) => {
                    // Conservative: treat unreadable/busy lock file as active rather than tearing
                    // down ACLs under a live sibling.
                    active = true;
                }
            }
        }
        Ok(active)
    }

    /// Claim explicit cleanup ownership for `ws_id`: fails with `ErrorKind::ResourceBusy` if any
    /// live `elfin` session still holds an active lease on this workspace.
    pub(crate) fn claim_cleanup(
        &self,
        ws_id: &str,
    ) -> io::Result<(Option<AclManifest>, FileLockGuard)> {
        let coord = self.acquire_coord_lock(ws_id)?;
        if self.has_active_leases(ws_id, &coord)? {
            return Err(io::Error::new(
                ErrorKind::ResourceBusy,
                "another active elfin sandbox session is currently running on this workspace; close it before cleaning up workspace ACLs",
            ));
        }
        let manifest = self.load_manifest(ws_id, &coord)?;
        Ok((manifest, coord))
    }
}

impl WorkspaceAclLease {
    /// Run a WAL + NTFS DACL mutation closure serialized under the per-workspace OS coordination lock.
    pub(crate) fn with_coord_lock<T>(
        &self,
        f: impl FnOnce(&FileLockGuard) -> io::Result<T>,
    ) -> io::Result<T> {
        let coord = self.store.acquire_coord_lock(&self.ws_id)?;
        f(&coord)
    }

    /// Merge WAL records into the shared manifest while already holding `coord`.
    pub(crate) fn merge_manifest_with_coord(
        &self,
        mutations: &[(PathBuf, bool)],
        coord: &FileLockGuard,
    ) -> io::Result<()> {
        self.store
            .merge_manifest(&self.ws_id, &self.canonical_workspace, mutations, coord)
    }

    /// Release this instance's OS lease lock and determine whether this instance is the last live
    /// owner responsible for tearing down workspace ACLs.
    pub(crate) fn release(&mut self) -> io::Result<LeaseReleaseOutcome> {
        // Release our own OS lock BEFORE acquiring coord_lock and probing sibling leases.
        let _ = self.guard.take();
        let _ = fs::remove_file(&self.lease_path);

        let coord = self.store.acquire_coord_lock(&self.ws_id)?;
        if self.store.has_active_leases(&self.ws_id, &coord)? {
            return Ok(LeaseReleaseOutcome::StillInUse);
        }
        let manifest = self.store.load_manifest(&self.ws_id, &coord)?;
        Ok(LeaseReleaseOutcome::LastOwner {
            manifest,
            coord_lock: coord,
        })
    }

    pub(crate) fn clear_manifest(&self, coord: &FileLockGuard) {
        self.store.clear_manifest(&self.ws_id, coord);
    }

    pub(crate) fn replace_manifest(
        &self,
        entries: &[AclManifestEntry],
        coord: &FileLockGuard,
    ) -> io::Result<()> {
        self.store
            .replace_manifest(&self.ws_id, &self.canonical_workspace, entries, coord)
    }
}

impl Drop for WorkspaceAclLease {
    fn drop(&mut self) {
        let _ = self.guard.take();
        let _ = fs::remove_file(&self.lease_path);
    }
}

/// Order manifest entries for safe NTFS inheritance teardown:
/// 1. All non-protected entries first (workspace root `OICI` Allow, toolchain dirs, `extra_read_dirs`),
///    so revoking the root Allow ACE prevents any child from re-inheriting AppContainer access;
/// 2. All protected carve-out entries last (`.git`, `.git/config`, `.env*`, sensitive paths)
///    ordered **parent before child** (ascending path component depth, then length), so a protected
///    parent like `.git` (which carried a read-only `OICI` RX Allow ACE) has its AppContainer ACE
///    removed BEFORE its protected child `.git/config` restores inheritance.
pub(crate) fn ordered_teardown_targets(entries: &[AclManifestEntry]) -> Vec<(PathBuf, bool)> {
    let mut non_protected: Vec<PathBuf> = Vec::new();
    let mut protected: Vec<PathBuf> = Vec::new();
    for entry in entries {
        if entry.added_dacl_protection {
            protected.push(PathBuf::from(&entry.path));
        } else {
            non_protected.push(PathBuf::from(&entry.path));
        }
    }
    protected.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.as_os_str().len().cmp(&b.as_os_str().len()))
            .then_with(|| a.cmp(b))
    });
    let mut out = Vec::with_capacity(entries.len());
    for p in non_protected {
        out.push((p, false));
    }
    for p in protected {
        out.push((p, true));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_store_dir(tag: &str) -> PathBuf {
        let seq = LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "elfin_acl_lease_test_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn concurrent_leases_defer_teardown_until_last_owner_and_preserve_protection_flag() {
        let dir = unique_store_dir("concurrent");
        let store = WorkspaceAclLeaseStore::for_dir(dir.clone()).unwrap();
        let ws = PathBuf::from("/tmp/fake-workspace");
        let ws_id = "ws_concurrent_01";

        let coord1 = store.acquire_coord_lock(ws_id).unwrap();
        let mut lease1 = store.acquire_lease(ws_id, &ws, &coord1).unwrap();
        lease1
            .merge_manifest_with_coord(
                &[
                    (ws.clone(), false),
                    (ws.join(".git").join("config"), true),
                    (ws.join(".git"), true),
                    (ws.join(".env"), true),
                ],
                &coord1,
            )
            .unwrap();
        drop(coord1);

        // Second concurrent session joins and records an already-protected `.git` with `false`
        // (because it observed `was_protected == true` from session 1) plus a new toolchain dir.
        let coord2 = store.acquire_coord_lock(ws_id).unwrap();
        let mut lease2 = store.acquire_lease(ws_id, &ws, &coord2).unwrap();
        store
            .merge_manifest(
                ws_id,
                &ws,
                &[
                    (ws.join(".git"), false),
                    (PathBuf::from("/opt/toolchain"), false),
                ],
                &coord2,
            )
            .unwrap();
        drop(coord2);

        // Explicit cleanup while leases are active MUST refuse with ResourceBusy.
        let busy = store.claim_cleanup(ws_id).unwrap_err();
        assert_eq!(busy.kind(), ErrorKind::ResourceBusy);

        // First lease exits: sibling is still live -> StillInUse.
        assert!(matches!(
            lease1.release().unwrap(),
            LeaseReleaseOutcome::StillInUse
        ));

        // Second (last) lease exits -> LastOwner with merged manifest preserving `added_dacl_protection=true`.
        let LeaseReleaseOutcome::LastOwner {
            manifest,
            coord_lock,
        } = lease2.release().unwrap()
        else {
            panic!("expected LastOwner");
        };
        let manifest = manifest.expect("manifest must exist");
        let ordered = ordered_teardown_targets(&manifest.entries);
        // Non-protected roots/toolchains MUST come before protected `.git`/`.env`, and protected
        // parent `.git` MUST come before protected child `.git/config`.
        assert_eq!(ordered[0], (ws.clone(), false));
        assert_eq!(ordered[1], (PathBuf::from("/opt/toolchain"), false));
        let git_pos = ordered
            .iter()
            .position(|(p, prot)| p == &ws.join(".git") && *prot)
            .expect(".git present");
        let git_cfg_pos = ordered
            .iter()
            .position(|(p, prot)| p == &ws.join(".git").join("config") && *prot)
            .expect(".git/config present");
        assert!(
            git_pos < git_cfg_pos,
            "parent `.git` ({git_pos}) must tear down BEFORE child `.git/config` ({git_cfg_pos}): {ordered:?}"
        );

        lease2.clear_manifest(&coord_lock);
        drop(coord_lock);

        let (after, _coord) = store.claim_cleanup(ws_id).unwrap();
        assert!(after.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_manifest_retains_failed_entries_with_protection_and_clears_when_empty() {
        let dir = unique_store_dir("partial_teardown");
        let store = WorkspaceAclLeaseStore::for_dir(dir.clone()).unwrap();
        let ws = PathBuf::from("/tmp/fake-workspace-partial");
        let ws_id = "ws_partial_01";

        let coord = store.acquire_coord_lock(ws_id).unwrap();
        store
            .merge_manifest(
                ws_id,
                &ws,
                &[(ws.clone(), false), (ws.join(".git"), true)],
                &coord,
            )
            .unwrap();

        // Simulate workspace root cleaned cleanly while `.git` transiently failed:
        // manifest must retain ONLY `.git` with `added_dacl_protection = true`.
        let remaining = vec![AclManifestEntry {
            path: ws.join(".git").to_string_lossy().into_owned(),
            added_dacl_protection: true,
        }];
        let lease = store.acquire_lease(ws_id, &ws, &coord).unwrap();
        lease.replace_manifest(&remaining, &coord).unwrap();
        let reloaded = store
            .load_manifest(ws_id, &coord)
            .unwrap()
            .expect("manifest must survive partial teardown");
        assert_eq!(reloaded.entries, remaining);

        // Once the retry clears all remaining entries, replace_manifest removes the file.
        drop(coord);
        lease
            .with_coord_lock(|coord| {
                lease.replace_manifest(&[], coord)?;
                assert!(store.load_manifest(ws_id, coord)?.is_none());
                Ok(())
            })
            .unwrap();
        drop(lease);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prop_ordered_teardown_and_multi_session_crash_interleavings_stay_monotonic() {
        // 1. Verify `ordered_teardown_targets` invariants across 128 deterministic shuffles.
        let base_entries = vec![
            AclManifestEntry {
                path: "/ws".into(),
                added_dacl_protection: false,
            },
            AclManifestEntry {
                path: "/opt/toolchain".into(),
                added_dacl_protection: false,
            },
            AclManifestEntry {
                path: "/ws/.git".into(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: "/ws/.git/config".into(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: "/ws/.git/hooks/pre-commit".into(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: "/ws/.env".into(),
                added_dacl_protection: true,
            },
        ];

        let mut state = 0x5EED_AC10_2026_1215u64;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        for iter in 0..128 {
            let mut shuffled = base_entries.clone();
            for i in (1..shuffled.len()).rev() {
                let j = (next_u64() as usize) % (i + 1);
                shuffled.swap(i, j);
            }
            let ordered = ordered_teardown_targets(&shuffled);
            assert_eq!(ordered.len(), shuffled.len());

            // Invariant A: every non-protected target precedes every protected target.
            let mut in_protected = false;
            let mut seen_protected: Vec<PathBuf> = Vec::new();
            for (path, prot) in &ordered {
                if *prot {
                    in_protected = true;
                    // Invariant B: no descendant may appear before its strict ancestor.
                    for prev in &seen_protected {
                        assert!(
                            !prev.starts_with(path) || prev == path,
                            "iter={iter}: child `{}` appeared before parent `{}`",
                            prev.display(),
                            path.display()
                        );
                    }
                    seen_protected.push(path.clone());
                } else {
                    assert!(
                        !in_protected,
                        "iter={iter}: non-protected `{}` appeared after protected entry",
                        path.display()
                    );
                }
            }
        }

        // 2. Randomized multi-session open / crash (Drop without release) / graceful release
        //    state machine proving: no premature teardown, stale lease reaping, and monotonic
        //    `added_dacl_protection` persistence.
        let dir = unique_store_dir("prop_leases");
        let store = WorkspaceAclLeaseStore::for_dir(dir.clone()).unwrap();
        let ws = PathBuf::from("/tmp/prop-ws");
        let ws_id = "ws_prop_sm";

        for round in 0..8 {
            let mut active: Vec<WorkspaceAclLease> = Vec::new();
            let mut expected_prot = false;
            for step in 0..10 {
                let op = next_u64() % 3;
                if active.is_empty() || (op == 0 && active.len() < 4) {
                    let coord = store.acquire_coord_lock(ws_id).unwrap();
                    let lease = store.acquire_lease(ws_id, &ws, &coord).unwrap();
                    let set_prot = (next_u64() & 1) == 0;
                    expected_prot |= set_prot;
                    store
                        .merge_manifest(
                            ws_id,
                            &ws,
                            &[(ws.clone(), false), (ws.join(".git"), set_prot)],
                            &coord,
                        )
                        .unwrap();
                    drop(coord);
                    active.push(lease);
                    assert_eq!(
                        store.claim_cleanup(ws_id).unwrap_err().kind(),
                        ErrorKind::ResourceBusy,
                        "round={round} step={step}: cleanup allowed while lease active"
                    );
                } else if op == 1 {
                    // Simulate abrupt process crash: drop lease without invoking `release()`.
                    let idx = (next_u64() as usize) % active.len();
                    let crashed = active.remove(idx);
                    drop(crashed);
                } else {
                    let idx = (next_u64() as usize) % active.len();
                    let mut closing = active.remove(idx);
                    let outcome = closing.release().unwrap();
                    if active.is_empty() {
                        match outcome {
                            LeaseReleaseOutcome::LastOwner {
                                manifest,
                                coord_lock,
                            } => {
                                let m = manifest.expect("manifest must survive until last owner");
                                let git_entry = m
                                    .entries
                                    .iter()
                                    .find(|e| e.path == ws.join(".git").to_string_lossy())
                                    .expect(".git entry must exist");
                                assert_eq!(
                                    git_entry.added_dacl_protection, expected_prot,
                                    "round={round} step={step}: added_dacl_protection monotonicity broken"
                                );
                                closing.clear_manifest(&coord_lock);
                                expected_prot = false;
                            }
                            LeaseReleaseOutcome::StillInUse => {
                                panic!("round={round} step={step}: last owner saw StillInUse");
                            }
                        }
                    } else {
                        assert!(
                            matches!(outcome, LeaseReleaseOutcome::StillInUse),
                            "round={round} step={step}: premature teardown while {} siblings live",
                            active.len()
                        );
                    }
                }
            }
            // Drop any remaining leases abruptly and verify `claim_cleanup` recovers cleanly.
            active.clear();
            let (manifest, coord) = store.claim_cleanup(ws_id).unwrap();
            if expected_prot {
                let m = manifest.expect("manifest must persist after abrupt crashes");
                let git_entry = m
                    .entries
                    .iter()
                    .find(|e| e.path == ws.join(".git").to_string_lossy())
                    .unwrap();
                assert!(git_entry.added_dacl_protection);
            }
            store.clear_manifest(ws_id, &coord);
            drop(coord);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
