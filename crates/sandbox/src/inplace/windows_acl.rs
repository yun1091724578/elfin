#![allow(unsafe_code)]
//! Audited Win32 NTFS ACL and AppContainer profile SID management for in-place workspace isolation.
//!
//! Security invariants:
//! - ONLY ever adds or revokes ACEs for the deterministic per-workspace `AppContainerSid` — NEVER
//!   modifies Owner, Users, Administrators, SYSTEM, or Everyone ACEs.
//! - NEVER grants `WRITE_DAC`, `WRITE_OWNER`, or `GENERIC_ALL` on writable directories (uses
//!   standard NTFS Modify `FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE |
//!   FILE_DELETE_CHILD` so sandboxed children cannot alter ACLs to remove explicit Deny ACEs).
//! - Explicitly checks existing DACLs before mutating so repeated runs take an O(1) fast-path skip.

use super::policy::{
    encode_hex_lower, inspect_workspace_git, is_drive_or_fs_root, is_sensitive_or_home_secret,
    is_user_home_root, is_windows_system_root, workspace_identity_hex, SensitivePathScanner,
    SensitiveTarget, SensitiveTargetKind, WorkspaceGitKind,
};
use elfin_fs::{strip_verbatim_prefix, user_home_dir};
use elfin_ir::SensitivePathPolicy;
use std::ffi::{c_void, OsStr};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, GENERIC_ALL};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, CreateWellKnownSid, DeleteAce, EqualSid, FreeSid, GetAce,
    GetAclInformation, GetSecurityDescriptorControl, WinBuiltinAnyPackageSid, ACCESS_ALLOWED_ACE,
    ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, INHERITED_ACE, OBJECT_INHERIT_ACE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW, DELETE, FILE_ALL_ACCESS,
    FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
const DRIVE_FIXED: u32 = 3;
const FILE_PERSISTENT_ACLS: u32 = 8;
const MAX_WELL_KNOWN_SID_SIZE: usize = 68;

/// Upper bound on directory entries walked before skipping synchronous NTFS `OICI` ACL
/// propagation on auto-discovered global toolchain directories (avoids multi-minute startup hangs
/// on 200k-file trees such as Anaconda or full Cargo registry caches; callers can still opt in
/// specific directories via `extra_read_dirs`).
const MAX_AUTO_TOOLCHAIN_ACL_ENTRIES: usize = 1_500;

/// Standard NTFS Modify mask (RWX + DELETE), intentionally excluding `FILE_DELETE_CHILD`
/// (so parent-directory rights can never override explicit Deny ACEs on protected children like
/// `.env` or `.git/config`), `WRITE_DAC`, and `WRITE_OWNER` (so the AppContainer cannot mutate
/// its own DACLs). Normal workspace files and subdirectories still inherit `DELETE` via `OICI`.
pub const WORKSPACE_RWX_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

/// Rights that must never be present on an AppContainer workspace Allow ACE.
const FORBIDDEN_APPCONTAINER_ALLOW_BITS: u32 = FILE_DELETE_CHILD | 0x000C_0000; // FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER

/// Read + execute mask granted to discovered read-only toolchain roots and `extra_read_dirs`.
pub const TOOLCHAIN_RX_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// Inheritance flags applied to directory ACEs (`OICI`: applies to this folder, subfolders, files).
pub const DIR_INHERIT_FLAGS: u32 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;

/// RAII wrapper for a Win32 `LocalAlloc`-allocated buffer freed via `LocalFree`.
pub struct LocalBuffer(pub *mut c_void);

impl Drop for LocalBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Buffer was allocated by a Win32 API returning a LocalAlloc pointer.
            unsafe {
                LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// RAII wrapper for a Win32 AppContainer `PSID` freed via `FreeSid`.
#[derive(Debug)]
pub struct OwnedSid(PSID);

// SAFETY: A Win32 SID is an immutable self-contained memory buffer owned exclusively by `OwnedSid`.
unsafe impl Send for OwnedSid {}
// SAFETY: Read-only access to the SID pointer is thread-safe across Win32 security APIs.
unsafe impl Sync for OwnedSid {}

impl OwnedSid {
    pub fn as_psid(&self) -> PSID {
        self.0
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SID was allocated by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName` and must be released with `FreeSid`.
            unsafe {
                FreeSid(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// Fill `buf` with cryptographically secure random bytes from Windows CNG (`BCryptGenRandom`).
pub fn fill_os_random(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let len = u32::try_from(buf.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "random buffer exceeds u32::MAX",
        )
    })?;
    // SAFETY: `buf` is a valid mutable slice of `len` bytes; null algorithm handle is valid with
    // `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom failed (NTSTATUS 0x{:08x})",
            status as u32
        )));
    }
    Ok(())
}

/// Generate a 128-bit lowercase hexadecimal CSPRNG token via Windows CNG (`BCryptGenRandom`).
pub fn random_hex_128() -> io::Result<String> {
    let mut raw = [0u8; 16];
    fill_os_random(&mut raw)?;
    Ok(encode_hex_lower(&raw))
}

/// Encode an `OsStr` as NUL-terminated UTF-16, rejecting embedded NUL code units.
pub fn encode_wide(s: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = s.as_ref().encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path or argument contains embedded NUL",
        ));
    }
    out.push(0);
    Ok(out)
}

fn ok_bool(v: i32) -> io::Result<()> {
    if v == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Fail-closed check requiring a local fixed NTFS volume supporting persistent ACLs.
pub fn validate_ntfs_fixed_volume(path: &Path) -> io::Result<()> {
    let stripped = strip_verbatim_prefix(path);
    if stripped.to_string_lossy().starts_with(r"\\") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows in-place sandbox requires a local fixed NTFS volume (UNC/network paths are unsupported; pass `--sandbox-mode off` if needed)",
        ));
    }
    let wide_path = encode_wide(&stripped)?;
    let mut volume = vec![0u16; 32768];
    let mut flags: u32 = 0;
    // SAFETY: Output buffers are validly sized and NUL-terminated UTF-16 pointers remain live.
    unsafe {
        ok_bool(GetVolumePathNameW(
            wide_path.as_ptr(),
            volume.as_mut_ptr(),
            volume.len() as u32,
        ))?;
        if GetDriveTypeW(volume.as_ptr()) != DRIVE_FIXED {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows in-place sandbox requires a local fixed drive (`DRIVE_FIXED`)",
            ));
        }
        ok_bool(GetVolumeInformationW(
            volume.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        ))?;
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows in-place sandbox requires an NTFS volume with `FILE_PERSISTENT_ACLS` (FAT32/exFAT cannot enforce AppContainer ACLs)",
        ));
    }
    Ok(())
}

/// Deterministic AppContainer profile name for a canonical workspace directory.
pub fn workspace_profile_name(canonical_workspace: &Path) -> io::Result<String> {
    let id = workspace_identity_hex(canonical_workspace)?;
    Ok(format!("Elfin.Workspace.{id}"))
}

/// Ensure the per-workspace AppContainer profile exists and return its `PSID`.
pub fn ensure_appcontainer_profile(profile_name: &str) -> io::Result<OwnedSid> {
    let wide_name = encode_wide(profile_name)?;
    let wide_desc = encode_wide("Elfin in-place workspace OS sandbox")?;
    let mut sid: PSID = null_mut();
    // SAFETY: All wide strings are NUL-terminated and live for the duration of the call.
    let hr = unsafe {
        CreateAppContainerProfile(
            wide_name.as_ptr(),
            wide_name.as_ptr(),
            wide_desc.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    if hr >= 0 && !sid.is_null() {
        return Ok(OwnedSid(sid));
    }
    if hr == HRESULT_ALREADY_EXISTS {
        return derive_appcontainer_sid(profile_name);
    }
    Err(io::Error::other(format!(
        "AppContainer profile `{profile_name}` unavailable (HRESULT 0x{:08x})",
        hr as u32
    )))
}

/// Derive the deterministic `PSID` for an AppContainer profile name without creating it.
pub fn derive_appcontainer_sid(profile_name: &str) -> io::Result<OwnedSid> {
    let wide_name = encode_wide(profile_name)?;
    let mut sid: PSID = null_mut();
    // SAFETY: `wide_name` is NUL-terminated UTF-16; `sid` receives a `FreeSid`-owned pointer.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &mut sid) };
    if hr < 0 || sid.is_null() {
        return Err(io::Error::other(format!(
            "DeriveAppContainerSidFromAppContainerName `{profile_name}` failed (HRESULT 0x{:08x})",
            hr as u32
        )));
    }
    Ok(OwnedSid(sid))
}

/// Describes whether an ACL call modified the target DACL and whether it newly added
/// `SE_DACL_PROTECTED` (so rollback never strips pre-existing user DACL protection).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AclMutation {
    pub modified: bool,
    pub added_dacl_protection: bool,
}

/// Tracks newly added ACEs during setup and rolls them back in reverse order unless committed.
pub struct AclRollbackGuard {
    sid: PSID,
    touched: Vec<(PathBuf, bool)>,
    committed: bool,
}

impl AclRollbackGuard {
    pub fn new(sid: PSID) -> Self {
        Self {
            sid,
            touched: Vec::new(),
            committed: false,
        }
    }

    pub fn record(&mut self, path: PathBuf) {
        self.touched.push((path, false));
    }

    pub fn record_mutation(&mut self, path: PathBuf, mutation: AclMutation) {
        if mutation.modified {
            self.touched.push((path, mutation.added_dacl_protection));
        }
    }

    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for AclRollbackGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for (path, restore_unprotected) in self.touched.iter().rev() {
            let _ = revoke_sid_aces_with_protection(path, self.sid, *restore_unprotected);
        }
    }
}

fn query_file_dacl(wide_path: &[u16]) -> io::Result<(*mut ACL, LocalBuffer)> {
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    // SAFETY: `wide_path` is NUL-terminated; `sd` owns `dacl` and is freed via `LocalBuffer`.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok((dacl, LocalBuffer(sd)))
}

/// Apply an idempotent explicit `GRANT_ACCESS` ACE for `sid` on `path`.
/// Returns `Ok(true)` if the DACL was modified, `Ok(false)` on O(1) fast-path skip.
pub fn ensure_allow_ace(path: &Path, sid: PSID, mask: u32, inheritance: u32) -> io::Result<bool> {
    if is_drive_or_fs_root(path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to modify ACL on root path: {}", path.display()),
        ));
    }
    let wide_path = encode_wide(strip_verbatim_prefix(path))?;
    let (dacl, _sd_guard) = query_file_dacl(&wide_path)?;

    if dacl_has_explicit_allow(dacl, sid, mask, inheritance as u8) {
        return Ok(false);
    }

    let ea = build_explicit_access(sid, mask, SET_ACCESS, inheritance);
    apply_explicit_access(&wide_path, dacl, &ea)?;
    Ok(true)
}

/// Apply an idempotent read-only (`TOOLCHAIN_RX_MASK`) carve-out for `AppContainerSid` on a
/// workspace-internal directory such as `.git`, preventing the AppContainer from inheriting
/// workspace write/delete permissions into `.git` while keeping host user ACEs 100% intact.
pub fn ensure_readonly_carveout_ace(path: &Path, sid: PSID) -> io::Result<AclMutation> {
    ensure_readonly_carveout_ace_with_inherit(path, sid, DIR_INHERIT_FLAGS)
}

/// Apply an idempotent read-only (`TOOLCHAIN_RX_MASK`) carve-out for `AppContainerSid` on a
/// workspace-internal regular file (such as a Git worktree/submodule `.git` file) WITHOUT
/// `DIR_INHERIT_FLAGS`.
pub fn ensure_readonly_file_carveout_ace(path: &Path, sid: PSID) -> io::Result<AclMutation> {
    ensure_readonly_carveout_ace_with_inherit(path, sid, 0)
}

fn ensure_readonly_carveout_ace_with_inherit(
    path: &Path,
    sid: PSID,
    inherit: u32,
) -> io::Result<AclMutation> {
    if is_drive_or_fs_root(path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to apply read-only carve-out ACL on root path: {}",
                path.display()
            ),
        ));
    }
    let wide_path = encode_wide(strip_verbatim_prefix(path))?;
    let (dacl, sd_guard) = query_file_dacl(&wide_path)?;

    let was_protected = is_sd_dacl_protected(sd_guard.0);
    if was_protected
        && dacl_has_explicit_allow(dacl, sid, TOOLCHAIN_RX_MASK, inherit as u8)
        && !dacl_has_write_or_delete_allow_for_sid(dacl, sid)
    {
        return Ok(AclMutation::default());
    }

    if !dacl.is_null() {
        let ace_count = get_acl_ace_count(dacl);
        let mut to_delete = Vec::new();
        for idx in 0..ace_count {
            if ace_matches_sid(dacl, idx, sid, true) {
                to_delete.push(idx);
            } else {
                clear_inherited_flag_on_ace(dacl, idx);
            }
        }
        for idx in to_delete.into_iter().rev() {
            // SAFETY: `dacl` is a valid mutable ACL inside `sd` and `idx < AceCount`.
            unsafe {
                ok_bool(DeleteAce(dacl, idx))?;
            }
        }
    }

    let ea = build_explicit_access(sid, TOOLCHAIN_RX_MASK, GRANT_ACCESS, inherit);
    apply_explicit_access_with_info(
        &wide_path,
        dacl,
        &ea,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
    )?;
    Ok(AclMutation {
        modified: true,
        added_dacl_protection: !was_protected,
    })
}

/// Apply an idempotent AppContainer isolation carve-out on a sensitive workspace target:
/// 1. Strips any inherited or explicit `AppContainerSid` Allow ACE while preserving every other
///    trustee ACE (Owner, Users, Authenticated Users, Administrators, SYSTEM) verbatim;
/// 2. Adds an explicit `DENY_ACCESS` (`FILE_ALL_ACCESS | GENERIC_ALL`) ACE for `AppContainerSid`;
/// 3. Marks the DACL `PROTECTED_DACL_SECURITY_INFORMATION` so the workspace root's `OICI` Allow
///    ACE for `AppContainerSid` cannot re-inherit into the sensitive file or directory.
///
/// Why `PROTECTED_DACL_SECURITY_INFORMATION` is required on Windows: Windows `SeAccessCheck`'s
/// AppContainer pass does NOT let an `ACCESS_DENIED_ACE` override an inherited `ACCESS_ALLOWED_ACE`
/// for the same Package SID in all configurations; stripping the Package SID's Allow ACE while
/// protecting inheritance guarantees the kernel denies the AppContainer with `ERROR_ACCESS_DENIED`
/// while leaving normal host user processes 100% unaffected.
///
/// Returns `Ok(true)` if the DACL was modified, `Ok(false)` on O(1) fast-path skip.
pub fn ensure_deny_ace(path: &Path, sid: PSID, is_dir: bool) -> io::Result<AclMutation> {
    if is_drive_or_fs_root(path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to apply deny ACL on root path: {}",
                path.display()
            ),
        ));
    }
    let wide_path = encode_wide(strip_verbatim_prefix(path))?;
    let (dacl, sd_guard) = query_file_dacl(&wide_path)?;

    let inherit = if is_dir { DIR_INHERIT_FLAGS } else { 0 };
    let was_protected = is_sd_dacl_protected(sd_guard.0);
    if was_protected
        && !dacl_has_any_allow_for_sid(dacl, sid)
        && dacl_has_explicit_deny(dacl, sid, inherit as u8)
    {
        return Ok(AclMutation::default());
    }

    // Remove ALL existing ACEs (inherited or explicit) matching `AppContainerSid` ONLY, keeping
    // Owner/Users/Administrators/SYSTEM ACEs 100% intact, and clear `INHERITED_ACE` on the kept
    // host ACEs so they survive `PROTECTED_DACL_SECURITY_INFORMATION` as explicit ACEs.
    if !dacl.is_null() {
        let ace_count = get_acl_ace_count(dacl);
        let mut to_delete = Vec::new();
        for idx in 0..ace_count {
            if ace_matches_sid(dacl, idx, sid, true) {
                to_delete.push(idx);
            } else {
                clear_inherited_flag_on_ace(dacl, idx);
            }
        }
        for idx in to_delete.into_iter().rev() {
            // SAFETY: `dacl` is a valid mutable ACL inside `sd` and `idx < AceCount`.
            unsafe {
                ok_bool(DeleteAce(dacl, idx))?;
            }
        }
    }

    // Add explicit `DENY_ACCESS` (`FILE_ALL_ACCESS | GENERIC_ALL`) for `AppContainerSid` ONLY.
    let ea = build_explicit_access(sid, FILE_ALL_ACCESS | GENERIC_ALL, DENY_ACCESS, inherit);
    apply_explicit_access_with_info(
        &wide_path,
        dacl,
        &ea,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
    )?;
    Ok(AclMutation {
        modified: true,
        added_dacl_protection: !was_protected,
    })
}

/// Apply explicit Deny ACEs for `AppContainerSid` on all scanned workspace sensitive targets.
pub fn apply_sensitive_deny_aces(
    targets: &[SensitiveTarget],
    sid: PSID,
    rollback: Option<&mut AclRollbackGuard>,
) -> io::Result<()> {
    let mut rollback = rollback;
    for target in targets {
        let is_dir = target.kind == SensitiveTargetKind::Directory;
        if let Some(canon) = &target.canonical_path {
            let mut_res = ensure_deny_ace(canon, sid, is_dir)?;
            if let Some(rb) = rollback.as_deref_mut() {
                rb.record_mutation(canon.clone(), mut_res);
            }
        }
        if !target.escapes_workspace
            && target
                .canonical_path
                .as_ref()
                .is_none_or(|c| c != &target.lexical_path)
        {
            let mut_res = ensure_deny_ace(&target.lexical_path, sid, is_dir)?;
            if let Some(rb) = rollback.as_deref_mut() {
                rb.record_mutation(target.lexical_path.clone(), mut_res);
            }
        }
    }
    Ok(())
}

/// Apply idempotent RX ACEs for `AppContainerSid` on validated read-only directories.
/// Never touches `%USERPROFILE%` root, drive roots, Windows system roots, or sensitive paths.
///
/// When `enforce_entry_budget` is `true` (auto-discovered global toolchain dirs), directories
/// exceeding `MAX_AUTO_TOOLCHAIN_ACL_ENTRIES` or already granting `ALL APPLICATION PACKAGES` RX
/// are skipped so startup stays bounded in milliseconds. Explicit `extra_read_dirs` pass
/// `enforce_entry_budget = false`.
pub fn apply_toolchain_rx_aces(
    dirs: &[PathBuf],
    sid: PSID,
    policy: &SensitivePathPolicy,
    enforce_entry_budget: bool,
    rollback: &mut AclRollbackGuard,
) {
    let home = user_home_dir();
    let app_pkg_sid = create_all_app_packages_sid().ok();
    for dir in dirs {
        if !dir.is_dir()
            || is_drive_or_fs_root(dir)
            || is_user_home_root(dir, home.as_deref())
            || is_windows_system_root(dir)
            || is_sensitive_or_home_secret(dir, home.as_deref(), policy)
        {
            continue;
        }
        if enforce_entry_budget {
            if let Some(ref pkg_buf) = app_pkg_sid {
                if path_already_has_rx_for_sid(dir, pkg_buf.as_ptr() as PSID, true) {
                    continue;
                }
            }
            if path_already_has_rx_for_sid(dir, sid, false) {
                continue;
            }
            if !dir_entries_within_budget(dir, MAX_AUTO_TOOLCHAIN_ACL_ENTRIES) {
                continue;
            }
        }
        // Best-effort for read-only/admin-owned user toolchain dirs (some dirs outside Program Files
        // may already grant Everyone/Users RX or be owned by TrustedInstaller).
        if let Ok(true) = ensure_allow_ace(dir, sid, TOOLCHAIN_RX_MASK, DIR_INHERIT_FLAGS) {
            rollback.record(dir.clone());
        }
    }
}

fn create_all_app_packages_sid() -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_WELL_KNOWN_SID_SIZE];
    let mut size = buf.len() as u32;
    // SAFETY: `buf` is sized to hold `WinBuiltinAnyPackageSid` (`S-1-15-2-1`).
    unsafe {
        ok_bool(CreateWellKnownSid(
            WinBuiltinAnyPackageSid,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        ))?;
    }
    buf.truncate(size as usize);
    Ok(buf)
}

fn path_already_has_rx_for_sid(path: &Path, sid: PSID, allow_inherited: bool) -> bool {
    let Ok(wide_path) = encode_wide(strip_verbatim_prefix(path)) else {
        return false;
    };
    let Ok((dacl, _sd_guard)) = query_file_dacl(&wide_path) else {
        return false;
    };
    dacl_has_allow(
        dacl,
        sid,
        TOOLCHAIN_RX_MASK,
        DIR_INHERIT_FLAGS as u8,
        allow_inherited,
    )
}

fn dir_entries_within_budget(root: &Path, budget: usize) -> bool {
    let mut stack = vec![root.to_path_buf()];
    let mut count = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            count += 1;
            if count > budget {
                return false;
            }
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() && !ft.is_symlink() {
                    stack.push(entry.path());
                }
            }
        }
    }
    true
}

/// Remove ALL explicit (non-inherited) Allow and Deny ACEs for `sid` from `path`, leaving every
/// other trustee (Owner, Users, Administrators, SYSTEM, Everyone) AND any pre-existing
/// `SE_DACL_PROTECTED` protection state untouched.
pub fn revoke_sid_aces(path: &Path, sid: PSID) -> io::Result<bool> {
    revoke_sid_aces_with_protection(path, sid, false)
}

fn revoke_sid_aces_with_protection(
    path: &Path,
    sid: PSID,
    restore_unprotected: bool,
) -> io::Result<bool> {
    if is_drive_or_fs_root(path) || !path.exists() {
        return Ok(false);
    }
    let wide_path = encode_wide(strip_verbatim_prefix(path))?;
    let (dacl, sd_guard) = query_file_dacl(&wide_path)?;
    if dacl.is_null() {
        return Ok(false);
    }

    let ace_count = get_acl_ace_count(dacl);
    let mut indices_to_delete = Vec::new();
    for idx in 0..ace_count {
        if ace_matches_sid(dacl, idx, sid, false) {
            indices_to_delete.push(idx);
        }
    }
    // Never touch the DACL on files/directories that carry zero explicit ACEs for our
    // `AppContainerSid` — preserves user-protected private DACLs untouched.
    if indices_to_delete.is_empty() {
        return Ok(false);
    }
    let was_protected = is_sd_dacl_protected(sd_guard.0);

    // Delete in reverse index order so earlier indices remain valid.
    for idx in indices_to_delete.into_iter().rev() {
        // SAFETY: `dacl` is a valid mutable ACL inside `sd` and `idx < AceCount`.
        unsafe {
            ok_bool(DeleteAce(dacl, idx))?;
        }
    }

    // Only clear `SE_DACL_PROTECTED` when an in-flight rollback explicitly knows Elfin itself
    // transitioned the DACL from unprotected -> protected; standalone cleanup preserves existing
    // `SE_DACL_PROTECTED` (host user/Admin/SYSTEM ACEs remain explicit and intact).
    let sec_info = if restore_unprotected && was_protected {
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION
    };

    // SAFETY: `wide_path` is NUL-terminated and `dacl` is a valid ACL.
    let set_status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr() as *mut u16,
            SE_FILE_OBJECT,
            sec_info,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_status as i32));
    }
    Ok(true)
}

/// Remove standing `AppContainerSid` ACEs from `workspace`, its `.git` entry (dir or regular file),
/// and all scanned sensitive files/dirs including `extra_deny_paths`.
pub fn cleanup_workspace_acls_windows_with_extra_denies(
    workspace: &Path,
    extra_deny_paths: &[String],
) -> io::Result<()> {
    let canonical_ws = strip_verbatim_prefix(&workspace.canonicalize()?);
    validate_ntfs_fixed_volume(&canonical_ws)?;
    let profile_name = workspace_profile_name(&canonical_ws)?;
    let sid = derive_appcontainer_sid(&profile_name)?;

    let scanner = SensitivePathScanner::new(extra_deny_paths);
    if let Ok(targets) = scanner.scan_workspace(&canonical_ws) {
        for target in targets {
            if let Some(canon) = &target.canonical_path {
                let _ = revoke_sid_aces(canon, sid.as_psid());
            }
            if !target.escapes_workspace {
                let _ = revoke_sid_aces(&target.lexical_path, sid.as_psid());
            }
        }
    }
    if matches!(
        inspect_workspace_git(&canonical_ws),
        WorkspaceGitKind::Directory | WorkspaceGitKind::File
    ) {
        let _ = revoke_sid_aces(&canonical_ws.join(".git"), sid.as_psid());
    }
    let _ = revoke_sid_aces(&canonical_ws, sid.as_psid())?;
    Ok(())
}

fn build_explicit_access(sid: PSID, mask: u32, mode: i32, inheritance: u32) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    }
}

fn apply_explicit_access(
    wide_path: &[u16],
    existing_dacl: *const ACL,
    ea: &EXPLICIT_ACCESS_W,
) -> io::Result<()> {
    apply_explicit_access_with_info(wide_path, existing_dacl, ea, DACL_SECURITY_INFORMATION)
}

fn apply_explicit_access_with_info(
    wide_path: &[u16],
    existing_dacl: *const ACL,
    ea: &EXPLICIT_ACCESS_W,
    security_info: u32,
) -> io::Result<()> {
    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: `ea` is initialized and `new_dacl` is freed via `LocalBuffer`.
    let acl_status = unsafe { SetEntriesInAclW(1, ea, existing_dacl, &mut new_dacl) };
    if acl_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(acl_status as i32));
    }
    let _new_dacl_guard = LocalBuffer(new_dacl.cast());

    // SAFETY: `wide_path` is NUL-terminated and `new_dacl` is valid until `_new_dacl_guard` drops.
    let set_status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr() as *mut u16,
            SE_FILE_OBJECT,
            security_info,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_status as i32));
    }
    Ok(())
}

fn is_sd_dacl_protected(sd: *mut c_void) -> bool {
    if sd.is_null() {
        return false;
    }
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is a valid security descriptor returned by `GetNamedSecurityInfoW`.
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return false;
    }
    (control & SE_DACL_PROTECTED) != 0
}

fn clear_inherited_flag_on_ace(dacl: *mut ACL, index: u32) {
    let mut ace_ptr: *mut c_void = null_mut();
    // SAFETY: `index` is bounded by `AceCount` on mutable `dacl` inside `sd`.
    if unsafe { GetAce(dacl, index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
        return;
    }
    // SAFETY: Every ACE starts with `ACE_HEADER`.
    unsafe {
        let header = &mut *ace_ptr.cast::<ACE_HEADER>();
        header.AceFlags &= !(INHERITED_ACE as u8);
    }
}

fn dacl_has_any_allow_for_sid(dacl: *const ACL, sid: PSID) -> bool {
    let count = get_acl_ace_count(dacl);
    for idx in 0..count {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `idx < count` on valid `dacl`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: ACE header precedes `ACCESS_ALLOWED_ACE`.
        unsafe {
            let header = &*ace_ptr.cast::<ACE_HEADER>();
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            let ace = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
            let ace_sid = std::ptr::addr_of!((*ace).SidStart) as PSID;
            if EqualSid(ace_sid, sid) != 0 {
                return true;
            }
        }
    }
    false
}

fn get_acl_ace_count(dacl: *const ACL) -> u32 {
    if dacl.is_null() {
        return 0;
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `dacl` is non-null and `info` is validly sized for `AclSizeInformation`.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            std::ptr::from_mut(&mut info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        0
    } else {
        info.AceCount
    }
}

fn ace_matches_sid(dacl: *const ACL, index: u32, sid: PSID, include_inherited: bool) -> bool {
    let mut ace_ptr: *mut c_void = null_mut();
    // SAFETY: `index` is bounded by `AceCount` queried from `dacl`.
    if unsafe { GetAce(dacl, index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
        return false;
    }
    // SAFETY: Every ACE begins with `ACE_HEADER`; Allow/Deny ACEs have identical `SidStart` offset.
    unsafe {
        let header = &*ace_ptr.cast::<ACE_HEADER>();
        if !include_inherited && (header.AceFlags & (INHERITED_ACE as u8)) != 0 {
            return false;
        }
        match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => {
                let ace = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
                let ace_sid = std::ptr::addr_of!((*ace).SidStart) as PSID;
                EqualSid(ace_sid, sid) != 0
            }
            ACCESS_DENIED_ACE_TYPE => {
                let ace = ace_ptr.cast::<ACCESS_DENIED_ACE>();
                let ace_sid = std::ptr::addr_of!((*ace).SidStart) as PSID;
                EqualSid(ace_sid, sid) != 0
            }
            _ => false,
        }
    }
}

fn dacl_has_explicit_allow(dacl: *const ACL, sid: PSID, mask: u32, required_inherit: u8) -> bool {
    dacl_has_allow(dacl, sid, mask, required_inherit, false)
}

fn dacl_has_allow(
    dacl: *const ACL,
    sid: PSID,
    mask: u32,
    required_inherit: u8,
    allow_inherited: bool,
) -> bool {
    let count = get_acl_ace_count(dacl);
    for idx in 0..count {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `idx < count` on valid `dacl`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: ACE header precedes `ACCESS_ALLOWED_ACE` fields.
        unsafe {
            let header = &*ace_ptr.cast::<ACE_HEADER>();
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE
                || (!allow_inherited && (header.AceFlags & (INHERITED_ACE as u8)) != 0)
                || (header.AceFlags & required_inherit) != required_inherit
            {
                continue;
            }
            let ace = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
            let ace_sid = std::ptr::addr_of!((*ace).SidStart) as PSID;
            if EqualSid(ace_sid, sid) != 0
                && ((*ace).Mask & mask) == mask
                && (allow_inherited || ((*ace).Mask & FORBIDDEN_APPCONTAINER_ALLOW_BITS) == 0)
            {
                return true;
            }
        }
    }
    false
}

fn dacl_has_write_or_delete_allow_for_sid(dacl: *const ACL, sid: PSID) -> bool {
    const WRITE_OR_DELETE_MASK: u32 = FILE_GENERIC_WRITE
        | DELETE
        | FILE_DELETE_CHILD
        | FORBIDDEN_APPCONTAINER_ALLOW_BITS
        | GENERIC_ALL;
    let count = get_acl_ace_count(dacl);
    for idx in 0..count {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `idx < count` on valid `dacl`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: ACE header precedes `ACCESS_ALLOWED_ACE` fields.
        unsafe {
            let header = &*ace_ptr.cast::<ACE_HEADER>();
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            let ace = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
            let ace_sid = std::ptr::addr_of!((*ace).SidStart) as PSID;
            if EqualSid(ace_sid, sid) != 0 && ((*ace).Mask & WRITE_OR_DELETE_MASK) != 0 {
                return true;
            }
        }
    }
    false
}

fn dacl_has_explicit_deny(dacl: *const ACL, sid: PSID, required_inherit: u8) -> bool {
    let required_bits = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
    let count = get_acl_ace_count(dacl);
    for idx in 0..count {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `idx < count` on valid `dacl`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: ACE header precedes `ACCESS_DENIED_ACE` fields.
        unsafe {
            let header = &*ace_ptr.cast::<ACE_HEADER>();
            if header.AceType != ACCESS_DENIED_ACE_TYPE
                || (header.AceFlags & (INHERITED_ACE as u8)) != 0
                || (header.AceFlags & required_inherit) != required_inherit
            {
                continue;
            }
            let ace = ace_ptr.cast::<ACCESS_DENIED_ACE>();
            let ace_sid = std::ptr::addr_of!((*ace).SidStart) as PSID;
            if EqualSid(ace_sid, sid) != 0 && ((*ace).Mask & required_bits) == required_bits {
                return true;
            }
        }
    }
    false
}
