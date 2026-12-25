//! Pure-safe (zero-`unsafe`) Windows NTFS ACL Write-Ahead Log (WAL) planning, rollback, and
//! manifest teardown orchestration layered cleanly above `windows_acl`, `acl_lease`, and `policy`.

use super::acl_lease::{
    ordered_teardown_targets, AclManifestEntry, WorkspaceAclLease, WorkspaceAclLeaseStore,
};
use super::config::InPlaceSandboxConfig;
use super::policy::{
    inspect_workspace_git, is_drive_or_fs_root, is_sensitive_or_home_secret, is_user_home_root,
    is_windows_system_root, workspace_identity_hex, SensitivePathScanner, SensitiveTarget,
    SensitiveTargetKind, ToolchainDiscovery, WorkspaceGitKind,
};
use super::windows_acl::{
    self, AclMutation, OwnedSid, DIR_INHERIT_FLAGS, TOOLCHAIN_RX_MASK, WORKSPACE_RWX_MASK,
};
use crate::error::SandboxError;
use corin_process::{SandboxCapabilities, SandboxPolicy};
use elfin_fs::{strip_verbatim_prefix, user_home_dir};
use elfin_ir::{
    SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport,
    SensitivePathMatchKind, SensitivePathPolicy,
};
use std::io;
use std::path::{Path, PathBuf};

/// Single-source-of-truth honest [`SandboxStatusReport`] builder shared by eager
/// [`super::windows::WindowsInPlaceBackend`] and [`crate::DeferredInPlaceSandbox`].
pub(crate) fn build_windows_status_report(
    config: &InPlaceSandboxConfig,
    loopback_exempt: bool,
    scan_truncated: bool,
) -> SandboxStatusReport {
    let (mut enforcement, network_isolated, mut gaps) = match config.network_mode {
        SandboxNetworkMode::Disabled => (SandboxEnforcementLevel::Full, true, Vec::new()),
        SandboxNetworkMode::LoopbackProxy { .. } if loopback_exempt => (
            SandboxEnforcementLevel::Full,
            true,
            vec!["windows_loopback_exemption_all_ports".to_string()],
        ),
        SandboxNetworkMode::LoopbackProxy { .. } => (
            SandboxEnforcementLevel::Partial,
            false,
            vec![
                "windows_loopback_exemption_unavailable".to_string(),
                "network_proxy_advisory_only".to_string(),
            ],
        ),
        SandboxNetworkMode::HostUnrestricted => (
            SandboxEnforcementLevel::Partial,
            false,
            vec!["network_unrestricted".to_string()],
        ),
    };
    if scan_truncated {
        gaps.push("sensitive_scan_truncated".to_string());
        enforcement = SandboxEnforcementLevel::Partial;
    }
    SandboxStatusReport {
        mode: SandboxModeKind::InPlaceWorkspace,
        backend: "windows-appcontainer".to_string(),
        enforcement,
        network_isolated,
        sensitive_paths_masked: true,
        memory_limit_bytes: config.memory_limit_bytes.map(|n| n as u64),
        max_processes: config.active_process_limit,
        gaps,
    }
}

/// Single-source-of-truth [`SandboxCapabilities`] builder shared by eager
/// [`super::windows::WindowsInPlaceBackend`] and [`crate::DeferredInPlaceSandbox`].
pub(crate) fn build_windows_capabilities(
    config: &InPlaceSandboxConfig,
    loopback_exempt: bool,
    policy: &SandboxPolicy,
) -> SandboxCapabilities {
    let network_isolated = match config.network_mode {
        SandboxNetworkMode::Disabled => true,
        SandboxNetworkMode::LoopbackProxy { .. } => loopback_exempt,
        SandboxNetworkMode::HostUnrestricted => false,
    };
    SandboxCapabilities {
        env_filtered: true,
        process_tree_isolated: true,
        resource_limits_applied: true,
        no_new_privs: false,
        ui_isolated: true,
        network_isolated: network_isolated || !policy.deny_network,
        fs_isolated: true,
    }
}

/// Tracks newly added ACEs during setup and rolls them back in safe NTFS inheritance order
/// (non-protected Allow ACEs first, then protected carve-outs parent-before-child) unless committed.
pub(crate) struct AclRollbackGuard<'a> {
    sid: &'a OwnedSid,
    touched: Vec<(PathBuf, bool)>,
    committed: bool,
}

impl<'a> AclRollbackGuard<'a> {
    pub(crate) fn new(sid: &'a OwnedSid) -> Self {
        Self {
            sid,
            touched: Vec::new(),
            committed: false,
        }
    }

    pub(crate) fn record(&mut self, path: PathBuf) {
        self.touched.push((path, false));
    }

    pub(crate) fn record_mutation(&mut self, path: PathBuf, mutation: AclMutation) {
        if mutation.modified {
            self.touched.push((path, mutation.added_dacl_protection));
        }
    }

    pub(crate) fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for AclRollbackGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let manifest_entries: Vec<AclManifestEntry> = self
            .touched
            .iter()
            .map(|(path, added)| AclManifestEntry {
                path: path.to_string_lossy().into_owned(),
                added_dacl_protection: *added,
            })
            .collect();
        for (path, restore_unprotected) in ordered_teardown_targets(&manifest_entries) {
            let _ =
                windows_acl::revoke_sid_aces_with_protection(&path, self.sid, restore_unprotected);
        }
    }
}

/// Planned protected `.git` read-only carve-out mutation `(git_path, is_dir, will_add_protection)`.
pub(crate) fn check_pending_git_carveout(
    canonical_workspace: &Path,
    sid: &OwnedSid,
    policy: &SensitivePathPolicy,
) -> io::Result<Option<(PathBuf, bool, bool)>> {
    if policy
        .check_path(".git")
        .is_some_and(|hit| hit.kind == SensitivePathMatchKind::ExtraDeny)
    {
        return Ok(None);
    }
    let git_path = canonical_workspace.join(".git");
    let is_dir = match inspect_workspace_git(canonical_workspace) {
        WorkspaceGitKind::Absent => return Ok(None),
        WorkspaceGitKind::Directory => true,
        WorkspaceGitKind::File => false,
        WorkspaceGitKind::Symlink => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to protect or follow workspace `.git` symlink/reparse point",
            ));
        }
    };
    if windows_acl::path_needs_readonly_carveout(&git_path, sid, is_dir)? {
        let added = !windows_acl::is_path_dacl_protected(&git_path)?;
        Ok(Some((git_path, is_dir, added)))
    } else {
        Ok(None)
    }
}

/// Collect sensitive targets that still require a protected Deny ACE `(path, is_dir, will_add_protection)`.
pub(crate) fn collect_pending_deny_targets(
    targets: &[SensitiveTarget],
    sid: &OwnedSid,
) -> io::Result<Vec<(PathBuf, bool, bool)>> {
    let mut pending = Vec::new();
    for target in targets {
        let is_dir = target.kind == SensitiveTargetKind::Directory;
        if let Some(canon) = &target.canonical_path {
            if windows_acl::path_needs_deny_ace(canon, sid, is_dir)? {
                let added = !windows_acl::is_path_dacl_protected(canon)?;
                pending.push((canon.clone(), is_dir, added));
            }
        }
        if !target.escapes_workspace
            && target
                .canonical_path
                .as_ref()
                .is_none_or(|c| c != &target.lexical_path)
            && windows_acl::path_needs_deny_ace(&target.lexical_path, sid, is_dir)?
        {
            let added = !windows_acl::is_path_dacl_protected(&target.lexical_path)?;
            pending.push((target.lexical_path.clone(), is_dir, added));
        }
    }
    // Protect deeper children before ancestors so `SetNamedSecurityInfoW` stops propagating
    // inheritance into already-protected subtrees (e.g. `.git/config` before `.git`).
    pending.sort_by(|a, b| {
        b.0.components()
            .count()
            .cmp(&a.0.components().count())
            .then_with(|| b.0.as_os_str().len().cmp(&a.0.as_os_str().len()))
            .then_with(|| a.0.cmp(&b.0))
    });
    Ok(pending)
}

pub(crate) fn apply_pending_git_carveout(
    pending: Option<&(PathBuf, bool, bool)>,
    sid: &OwnedSid,
    rollback: &mut AclRollbackGuard<'_>,
) -> io::Result<()> {
    let Some((git_path, is_dir, _)) = pending else {
        return Ok(());
    };
    let mut_res = if *is_dir {
        windows_acl::ensure_readonly_carveout_ace(git_path, sid)?
    } else {
        windows_acl::ensure_readonly_file_carveout_ace(git_path, sid)?
    };
    rollback.record_mutation(git_path.clone(), mut_res);
    Ok(())
}

pub(crate) fn apply_pending_deny_targets(
    pending: &[(PathBuf, bool, bool)],
    sid: &OwnedSid,
    rollback: &mut AclRollbackGuard<'_>,
) -> io::Result<()> {
    for (path, is_dir, _) in pending {
        let mut_res = windows_acl::ensure_deny_ace(path, sid, *is_dir)?;
        rollback.record_mutation(path.clone(), mut_res);
    }
    Ok(())
}

/// Filter validated explicit read-only `extra_read_dirs` candidates that actually need an explicit
/// RX ACE so WAL recording happens BEFORE any `SetNamedSecurityInfoW` call.
pub(crate) fn select_toolchain_rx_targets(
    dirs: &[PathBuf],
    sid: &OwnedSid,
    policy: &SensitivePathPolicy,
) -> Vec<PathBuf> {
    let home = user_home_dir();
    let app_pkg_sid = windows_acl::create_all_app_packages_sid().ok();
    let mut selected = Vec::new();
    for dir in dirs {
        if !dir.is_dir()
            || is_drive_or_fs_root(dir)
            || is_user_home_root(dir, home.as_deref())
            || is_windows_system_root(dir)
            || is_sensitive_or_home_secret(dir, home.as_deref(), policy)
        {
            continue;
        }
        if let Some(ref pkg_sid) = app_pkg_sid {
            if windows_acl::path_already_has_rx_for_sid(dir, pkg_sid, true) {
                continue;
            }
        }
        if !windows_acl::path_needs_allow_ace(dir, sid, TOOLCHAIN_RX_MASK, DIR_INHERIT_FLAGS)
            .unwrap_or(false)
        {
            continue;
        }
        selected.push(dir.clone());
    }
    selected
}

pub(crate) fn apply_selected_toolchain_rx_aces(
    dirs: &[PathBuf],
    sid: &OwnedSid,
    rollback: &mut AclRollbackGuard<'_>,
) {
    for dir in dirs {
        if let Ok(true) =
            windows_acl::ensure_allow_ace(dir, sid, TOOLCHAIN_RX_MASK, DIR_INHERIT_FLAGS)
        {
            rollback.record(dir.clone());
        }
    }
}

/// Filter validated explicit writable `extra_write_dirs` that require an RWX ACE before WAL write.
pub(crate) fn select_extra_write_rwx_targets(
    dirs: &[PathBuf],
    sid: &OwnedSid,
    policy: &SensitivePathPolicy,
) -> Vec<PathBuf> {
    let home = user_home_dir();
    let mut selected = Vec::new();
    for dir in dirs {
        if !dir.is_dir()
            || is_drive_or_fs_root(dir)
            || is_user_home_root(dir, home.as_deref())
            || is_windows_system_root(dir)
            || is_sensitive_or_home_secret(dir, home.as_deref(), policy)
        {
            continue;
        }
        if !windows_acl::path_needs_allow_ace(dir, sid, WORKSPACE_RWX_MASK, DIR_INHERIT_FLAGS)
            .unwrap_or(false)
        {
            continue;
        }
        selected.push(dir.clone());
    }
    selected
}

pub(crate) fn apply_selected_extra_write_rwx_aces(
    dirs: &[PathBuf],
    sid: &OwnedSid,
    rollback: &mut AclRollbackGuard<'_>,
) -> io::Result<()> {
    for dir in dirs {
        if windows_acl::ensure_allow_ace(dir, sid, WORKSPACE_RWX_MASK, DIR_INHERIT_FLAGS)? {
            rollback.record(dir.clone());
        }
    }
    Ok(())
}

/// Dynamically register a validated non-sensitive extra directory (`RX` or `RWX`) in the WAL and
/// apply its NTFS Allow ACE for `sid`, returning `(canonical_dir, modified)`.
pub(crate) fn ensure_extra_dir_acl(
    canonical_workspace: &Path,
    dir: &Path,
    writable: bool,
    sid: &OwnedSid,
    extra_deny_paths: &[String],
    acl_lease: Option<&WorkspaceAclLease>,
) -> Result<Option<(PathBuf, bool)>, SandboxError> {
    let home = user_home_dir();
    let safe = ToolchainDiscovery::sanitize_extra_read_dirs(
        canonical_workspace,
        &[dir.to_path_buf()],
        extra_deny_paths,
        home.as_deref(),
        true,
    );
    let Some(canon) = safe.into_iter().next() else {
        return Ok(None);
    };
    let mask = if writable {
        WORKSPACE_RWX_MASK
    } else {
        TOOLCHAIN_RX_MASK
    };
    if !windows_acl::path_needs_allow_ace(&canon, sid, mask, DIR_INHERIT_FLAGS)? {
        return Ok(Some((canon, false)));
    }
    let modified = if let Some(lease) = acl_lease {
        lease.with_coord_lock(|coord| {
            if !windows_acl::path_needs_allow_ace(&canon, sid, mask, DIR_INHERIT_FLAGS)? {
                return Ok(false);
            }
            lease.merge_manifest_with_coord(&[(canon.clone(), false)], coord)?;
            windows_acl::ensure_allow_ace(&canon, sid, mask, DIR_INHERIT_FLAGS)
        })?
    } else {
        windows_acl::ensure_allow_ace(&canon, sid, mask, DIR_INHERIT_FLAGS)?
    };
    Ok(Some((canon, modified)))
}

/// Sanitize and select explicit `--sandbox-read-dir` RX targets and `--sandbox-write-dir` RWX
/// targets before Phase 2 WAL recording.
pub(crate) fn plan_explicit_extra_dirs(
    canonical_workspace: &Path,
    config: &InPlaceSandboxConfig,
    sid: &OwnedSid,
    policy: &SensitivePathPolicy,
) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let home = user_home_dir();
    let explicit_read_targets = if !config.extra_read_dirs.is_empty() {
        let reads = ToolchainDiscovery::sanitize_extra_read_dirs(
            canonical_workspace,
            &config.extra_read_dirs,
            &config.extra_deny_paths,
            home.as_deref(),
            true,
        );
        select_toolchain_rx_targets(&reads, sid, policy)
    } else {
        Vec::new()
    };
    let sanitized_extra_writes = if !config.extra_write_dirs.is_empty() {
        ToolchainDiscovery::sanitize_extra_read_dirs(
            canonical_workspace,
            &config.extra_write_dirs,
            &config.extra_deny_paths,
            home.as_deref(),
            true,
        )
    } else {
        Vec::new()
    };
    let explicit_write_targets =
        select_extra_write_rwx_targets(&sanitized_extra_writes, sid, policy);
    (
        explicit_read_targets,
        sanitized_extra_writes,
        explicit_write_targets,
    )
}

/// Phase 2 + Phase 3 inputs for initial workspace AppContainer ACL WAL + mutation.
pub(crate) struct InitialWorkspaceAclPlan<'a> {
    pub ws_id: &'a str,
    pub canonical_workspace: &'a Path,
    pub sid: &'a OwnedSid,
    pub pending_git: Option<&'a (PathBuf, bool, bool)>,
    pub pending_denies: &'a [(PathBuf, bool, bool)],
    pub explicit_read_targets: &'a [PathBuf],
    pub explicit_write_targets: &'a [PathBuf],
}

/// Phase 2 (WAL durability) + Phase 3 (safe-ordered NTFS mutation with rollback guard).
/// Returns an uncommitted [`AclRollbackGuard`] so the caller can complete post-ACL setup
/// (such as private temp dir creation) before committing.
pub(crate) fn apply_initial_workspace_acls<'a>(
    lease_store: &WorkspaceAclLeaseStore,
    coord_lock: &elfin_fs::FileLockGuard,
    plan: &InitialWorkspaceAclPlan<'a>,
) -> Result<AclRollbackGuard<'a>, SandboxError> {
    let mut wal_entries: Vec<(PathBuf, bool)> = Vec::with_capacity(
        1 + usize::from(plan.pending_git.is_some())
            + plan.pending_denies.len()
            + plan.explicit_read_targets.len()
            + plan.explicit_write_targets.len(),
    );
    wal_entries.push((plan.canonical_workspace.to_path_buf(), false));
    if let Some((git_path, _, added_prot)) = plan.pending_git {
        wal_entries.push((git_path.clone(), *added_prot));
    }
    for (path, _, added_prot) in plan.pending_denies {
        wal_entries.push((path.clone(), *added_prot));
    }
    for dir in plan
        .explicit_read_targets
        .iter()
        .chain(plan.explicit_write_targets.iter())
    {
        wal_entries.push((dir.clone(), false));
    }
    lease_store.merge_manifest(
        plan.ws_id,
        plan.canonical_workspace,
        &wal_entries,
        coord_lock,
    )?;

    let mut rollback = AclRollbackGuard::new(plan.sid);
    apply_pending_deny_targets(plan.pending_denies, plan.sid, &mut rollback)?;
    apply_pending_git_carveout(plan.pending_git, plan.sid, &mut rollback)?;
    if windows_acl::ensure_allow_ace(
        plan.canonical_workspace,
        plan.sid,
        WORKSPACE_RWX_MASK,
        DIR_INHERIT_FLAGS,
    )? {
        rollback.record(plan.canonical_workspace.to_path_buf());
    }
    apply_selected_toolchain_rx_aces(plan.explicit_read_targets, plan.sid, &mut rollback);
    apply_selected_extra_write_rwx_aces(plan.explicit_write_targets, plan.sid, &mut rollback)?;
    Ok(rollback)
}

fn normalize_windows_path_for_prefix(path: &Path) -> String {
    strip_verbatim_prefix(path)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_strict_ancestor_path(ancestor: &Path, candidate: &Path) -> bool {
    let anc = normalize_windows_path_for_prefix(ancestor);
    let cand = normalize_windows_path_for_prefix(candidate);
    if anc.is_empty() || cand.len() <= anc.len() || !cand.starts_with(&anc) {
        return false;
    }
    cand.as_bytes().get(anc.len()) == Some(&b'\\')
}

fn apply_manifest_teardown_with<F>(
    entries: &[AclManifestEntry],
    mut revoke_fn: F,
) -> Vec<(AclManifestEntry, io::Error)>
where
    F: FnMut(&Path, bool) -> io::Result<bool>,
{
    let mut failed = Vec::new();
    let mut failed_ancestors: Vec<PathBuf> = Vec::new();
    for (path, restore_unprotected) in ordered_teardown_targets(entries) {
        if restore_unprotected {
            if let Some(anc) = failed_ancestors
                .iter()
                .find(|anc| is_strict_ancestor_path(anc, &path))
                .cloned()
            {
                failed.push((
                    AclManifestEntry {
                        path: path.to_string_lossy().into_owned(),
                        added_dacl_protection: true,
                    },
                    io::Error::other(format!(
                        "deferred teardown of protected path `{}` because ancestor `{}` could not be revoked",
                        path.display(),
                        anc.display()
                    )),
                ));
                failed_ancestors.push(path);
                continue;
            }
        }
        if let Err(err) = revoke_fn(&path, restore_unprotected) {
            failed_ancestors.push(path.clone());
            failed.push((
                AclManifestEntry {
                    path: path.to_string_lossy().into_owned(),
                    added_dacl_protection: restore_unprotected,
                },
                err,
            ));
        }
    }
    failed
}

/// Replay a persisted ACL manifest in safe NTFS inheritance order: revoke non-protected root &
/// toolchain Allow ACEs first, then revoke protected `.git` / sensitive carve-out ACEs parent-first
/// while restoring `UNPROTECTED_DACL_SECURITY_INFORMATION` and stripping Elfin-copied duplicate
/// host ACEs ONLY on paths where Elfin originally added protection. If revoking an ancestor fails,
/// protected descendants are deferred rather than exposing an inheritance-reflow window.
pub(crate) fn apply_manifest_teardown(
    entries: &[AclManifestEntry],
    sid: &OwnedSid,
) -> Vec<(AclManifestEntry, io::Error)> {
    apply_manifest_teardown_with(entries, |path, restore_unprotected| {
        windows_acl::revoke_sid_aces_with_protection(path, sid, restore_unprotected)
    })
}

pub(crate) fn cleanup_workspace_acls_windows_with_extra_denies(
    workspace: &Path,
    extra_deny_paths: &[String],
) -> io::Result<()> {
    let canonical_ws = strip_verbatim_prefix(&workspace.canonicalize()?);
    windows_acl::validate_ntfs_fixed_volume(&canonical_ws)?;
    let ws_id = workspace_identity_hex(&canonical_ws)?;
    let profile_name = windows_acl::workspace_profile_name(&canonical_ws)?;
    let sid = windows_acl::derive_appcontainer_sid(&profile_name)?;

    let store = WorkspaceAclLeaseStore::default_store()?;
    let (manifest, coord) = store.claim_cleanup(&ws_id)?;
    let mut errors: Vec<String> = Vec::new();
    if let Some(m) = manifest {
        let failed = apply_manifest_teardown(&m.entries, &sid);
        let mut remaining = Vec::with_capacity(failed.len());
        for (entry, err) in failed {
            errors.push(format!("{}: {err}", entry.path));
            remaining.push(entry);
        }
        store.replace_manifest(&ws_id, &canonical_ws, &remaining, &coord)?;
    }

    // Fallback scan revokes any orphaned ACEs not recorded in the manifest (e.g. from older Elfin
    // versions or manually deleted manifests). Always revoke workspace root first so `.git` and
    // sensitive files never re-inherit Allow ACEs.
    if let Err(err) = windows_acl::revoke_sid_aces(&canonical_ws, &sid) {
        errors.push(format!("{}: {err}", canonical_ws.display()));
    }
    if matches!(
        inspect_workspace_git(&canonical_ws),
        WorkspaceGitKind::Directory | WorkspaceGitKind::File
    ) {
        let git_path = canonical_ws.join(".git");
        if let Err(err) = windows_acl::revoke_sid_aces(&git_path, &sid) {
            errors.push(format!("{}: {err}", git_path.display()));
        }
    }
    let scanner = SensitivePathScanner::new(extra_deny_paths);
    if let Ok(targets) = scanner.scan_workspace(&canonical_ws) {
        for target in targets {
            if let Some(canon) = &target.canonical_path {
                if let Err(err) = windows_acl::revoke_sid_aces(canon, &sid) {
                    errors.push(format!("{}: {err}", canon.display()));
                }
            }
            if !target.escapes_workspace {
                if let Err(err) = windows_acl::revoke_sid_aces(&target.lexical_path, &sid) {
                    errors.push(format!("{}: {err}", target.lexical_path.display()));
                }
            }
        }
    }
    drop(coord);
    if !errors.is_empty() {
        return Err(io::Error::other(format!(
            "failed to clean up {} workspace ACL target(s): {}",
            errors.len(),
            errors.join("; ")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE, NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE,
    };

    #[test]
    fn projected_child_ace_flags_matches_win32_ntfs_inheritance_spec() {
        use windows_sys::Win32::Foundation::GENERIC_ALL;
        use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
        let oi = OBJECT_INHERIT_ACE as u8;
        let ci = CONTAINER_INHERIT_ACE as u8;
        let np = NO_PROPAGATE_INHERIT_ACE as u8;
        let io = INHERIT_ONLY_ACE as u8;
        let proj = windows_acl::parent_ace_projects_to_child_flags;

        // Concrete parent `(CI)` projects ONLY to `(CI)` on child dir — MUST NOT match custom `(OI|CI)`!
        assert!(proj(ci, FILE_GENERIC_READ, ci, true));
        assert!(!proj(ci, FILE_GENERIC_READ, oi | ci, true));
        assert!(!proj(ci, FILE_GENERIC_READ, 0, true));

        // Concrete parent `(CI|NP)` projects ONLY to `0` on child dir — MUST NOT match `(OI|CI)` or `(CI)`!
        assert!(proj(ci | np, FILE_GENERIC_READ, 0, true));
        assert!(!proj(ci | np, FILE_GENERIC_READ, oi | ci, true));
        assert!(!proj(ci | np, FILE_GENERIC_READ, ci, true));

        // Classic "Files only" (`OI|IO`) projects onto child dir as `OI|IO` and onto child file as `0`.
        assert!(proj(oi | io, FILE_GENERIC_READ, oi | io, true));
        assert!(!proj(oi | io, FILE_GENERIC_READ, oi | ci, true));
        assert!(proj(oi | io, FILE_GENERIC_READ, 0, false));

        // Drive-root split-ACE `(OI|CI|IO, GENERIC_ALL)` projects to BOTH effective `0` AND propagating `OI|CI|IO`.
        assert!(proj(oi | ci | io, GENERIC_ALL, 0, true));
        assert!(proj(oi | ci | io, GENERIC_ALL, oi | ci | io, true));
        assert!(proj(oi | ci | io, GENERIC_ALL, oi | ci, true));
        // Split-ACE with `(CI|IO, GENERIC_ALL)` still MUST NOT match custom `(OI|CI)`.
        assert!(!proj(ci | io, GENERIC_ALL, oi | ci, true));

        // `OI|NP` does not project to child dirs, only to child files as `0`.
        assert!(!proj(oi | np, FILE_GENERIC_READ, 0, true));
        assert!(!proj(oi | np, FILE_GENERIC_READ, oi | io, true));
        assert!(proj(oi | np, FILE_GENERIC_READ, 0, false));
        assert!(!proj(ci, FILE_GENERIC_READ, 0, false));
    }

    #[test]
    fn manifest_teardown_defers_protected_descendants_when_ancestor_revoke_fails() {
        let entries = vec![
            AclManifestEntry {
                path: r"C:\ws".to_string(),
                added_dacl_protection: false,
            },
            AclManifestEntry {
                path: r"C:\ws\.git".to_string(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: r"C:\ws\.git\config".to_string(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: r"C:\ws\.env".to_string(),
                added_dacl_protection: true,
            },
        ];

        // Case 1: Workspace root revoke fails -> ALL protected children under `C:\ws` MUST be skipped!
        let mut attempted = Vec::new();
        let failed = apply_manifest_teardown_with(&entries, |path, _restore| {
            attempted.push(path.to_string_lossy().into_owned());
            if path == Path::new(r"C:\ws") {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "busy root"))
            } else {
                Ok(true)
            }
        });
        assert_eq!(attempted, vec![r"C:\ws".to_string()]);
        assert_eq!(failed.len(), 4);

        // Case 2: Root succeeds, `.git` fails -> `.env` still cleans up, `.git\config` is deferred!
        let mut attempted2 = Vec::new();
        let failed2 = apply_manifest_teardown_with(&entries, |path, _restore| {
            attempted2.push(path.to_string_lossy().into_owned());
            if path == Path::new(r"C:\ws\.git") {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "busy .git"))
            } else {
                Ok(true)
            }
        });
        assert_eq!(
            attempted2,
            vec![
                r"C:\ws".to_string(),
                r"C:\ws\.env".to_string(),
                r"C:\ws\.git".to_string(),
            ]
        );
        let failed_paths: Vec<String> = failed2.into_iter().map(|(e, _)| e.path).collect();
        assert_eq!(
            failed_paths,
            vec![r"C:\ws\.git".to_string(), r"C:\ws\.git\config".to_string()]
        );
    }

    #[test]
    fn exhaustive_fault_masks_preserve_inheritance_safety_and_retry_convergence() {
        let canonical = vec![
            AclManifestEntry {
                path: r"C:\ws".to_string(),
                added_dacl_protection: false,
            },
            AclManifestEntry {
                path: r"C:\tools\py".to_string(),
                added_dacl_protection: false,
            },
            AclManifestEntry {
                path: r"C:\ws\.git".to_string(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: r"C:\ws\.git\config".to_string(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: r"C:\ws\.git\hooks\pre-commit".to_string(),
                added_dacl_protection: true,
            },
            AclManifestEntry {
                path: r"C:\ws\.env".to_string(),
                added_dacl_protection: true,
            },
        ];

        // Exhaustively inject faults across all 2^6 = 64 failure combinations and rotated input orders.
        for mask in 0u8..64u8 {
            let mut entries = canonical.clone();
            let rot = (mask as usize) % entries.len();
            entries.rotate_left(rot);

            let failing_paths: Vec<&str> = canonical
                .iter()
                .enumerate()
                .filter(|(idx, _)| (mask & (1 << idx)) != 0)
                .map(|(_, e)| e.path.as_str())
                .collect();

            let mut invoked: Vec<(PathBuf, bool)> = Vec::new();
            let mut failed_so_far: Vec<PathBuf> = Vec::new();
            let failed = apply_manifest_teardown_with(&entries, |path, restore| {
                // Core NTFS inheritance invariant: a protected child MUST NEVER have
                // UNPROTECTED_DACL_SECURITY_INFORMATION restored if any strict ancestor failed.
                if restore {
                    for anc in &failed_so_far {
                        assert!(
                            !is_strict_ancestor_path(anc, path),
                            "mask={mask:#08b}: restored inheritance on protected child `{}` despite failed ancestor `{}`",
                            path.display(),
                            anc.display()
                        );
                    }
                }
                invoked.push((path.to_path_buf(), restore));
                let p_str = path.to_string_lossy();
                if failing_paths.iter().any(|f| *f == p_str) {
                    failed_so_far.push(path.to_path_buf());
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected transient ACL fault",
                    ))
                } else {
                    Ok(true)
                }
            });

            // All non-protected entries invoked must appear before any protected entry.
            let mut saw_protected = false;
            for (_, restore) in &invoked {
                if *restore {
                    saw_protected = true;
                } else {
                    assert!(
                        !saw_protected,
                        "mask={mask:#08b}: non-protected revoke occurred after protected revoke"
                    );
                }
            }

            // Remaining manifest entries must retain exact `added_dacl_protection` flags and
            // converge cleanly to zero remaining entries once transient faults clear.
            let remaining: Vec<AclManifestEntry> = failed.into_iter().map(|(e, _)| e).collect();
            for rem in &remaining {
                let orig = canonical
                    .iter()
                    .find(|e| e.path == rem.path)
                    .expect("remaining entry must exist in original manifest");
                assert_eq!(rem.added_dacl_protection, orig.added_dacl_protection);
            }
            let retry_failed = apply_manifest_teardown_with(&remaining, |_path, _restore| Ok(true));
            assert!(
                retry_failed.is_empty(),
                "mask={mask:#08b}: retry teardown failed to converge: {retry_failed:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_fast_path_skips_idempotent_git_and_deny_targets() {
        let dir = std::env::temp_dir().join(format!(
            "elfin_acl_fastpath_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let git_dir = dir.join(".git");
        let hooks_dir = git_dir.join("hooks");
        let env_file = dir.join(".env");
        std::fs::create_dir_all(&hooks_dir).unwrap();
        std::fs::write(&env_file, "SECRET=1\n").unwrap();

        let profile = windows_acl::workspace_profile_name(&dir).unwrap();
        let sid = windows_acl::ensure_appcontainer_profile(&profile).unwrap();
        let psid = &sid;

        assert!(
            windows_acl::ensure_deny_ace(&hooks_dir, psid, true)
                .unwrap()
                .modified
        );
        assert!(
            windows_acl::ensure_deny_ace(&env_file, psid, false)
                .unwrap()
                .modified
        );
        assert!(
            windows_acl::ensure_readonly_carveout_ace(&git_dir, psid)
                .unwrap()
                .modified
        );
        assert!(windows_acl::ensure_allow_ace(
            &dir,
            psid,
            windows_acl::WORKSPACE_RWX_MASK,
            DIR_INHERIT_FLAGS
        )
        .unwrap());

        // Second pass MUST hit the O(1) fast-path skip for every target (dir & file deny, .git RO, root allow).
        assert!(
            !windows_acl::path_needs_readonly_carveout(&git_dir, psid, true).unwrap(),
            ".git RO carve-out must hit O(1) fast-path skip"
        );
        assert!(
            !windows_acl::ensure_readonly_carveout_ace(&git_dir, psid)
                .unwrap()
                .modified
        );
        assert!(
            !windows_acl::path_needs_deny_ace(&hooks_dir, psid, true).unwrap(),
            "directory Deny ACE must hit O(1) fast-path skip"
        );
        assert!(
            !windows_acl::path_needs_deny_ace(&env_file, psid, false).unwrap(),
            "file Deny ACE must hit O(1) fast-path skip"
        );
        assert!(
            !windows_acl::path_needs_allow_ace(
                &dir,
                psid,
                windows_acl::WORKSPACE_RWX_MASK,
                DIR_INHERIT_FLAGS
            )
            .unwrap(),
            "workspace root Allow ACE must hit O(1) fast-path skip"
        );

        let _ = windows_acl::revoke_sid_aces(&dir, psid);
        let _ = windows_acl::revoke_sid_aces_with_protection(&git_dir, psid, true);
        let _ = windows_acl::revoke_sid_aces_with_protection(&hooks_dir, psid, true);
        let _ = windows_acl::revoke_sid_aces_with_protection(&env_file, psid, true);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
