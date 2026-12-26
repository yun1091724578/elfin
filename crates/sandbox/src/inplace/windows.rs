#![allow(unsafe_code)]
//! Audited Win32 unelevated AppContainer in-place workspace OS sandbox backend.
//!
//! Launches children suspended inside a per-workspace Win32 AppContainer with explicit
//! `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, attaches
//! them to a Corin Win32 Job Object (`ManagedChild::attach_suspended`) with UI restrictions and
//! configured RAM/process limits, verifies `TokenAppContainerSid`, and resumes via `launch_managed`.

use super::acl_lease::{LeaseReleaseOutcome, WorkspaceAclLease, WorkspaceAclLeaseStore};
use super::config::{build_windows_command_line, encode_windows_env_block, InPlaceSandboxConfig};
use super::policy::{
    apply_host_injected_env, build_filtered_child_env, inspect_workspace_git,
    resolve_sandbox_cwd_with_extra_writes, validate_workspace_root, workspace_identity_hex,
    SensitivePathScanner, ToolchainDiscovery, WorkspaceGitKind,
};
use super::windows_acl::{
    derive_appcontainer_sid, encode_wide, ensure_allow_ace, ensure_appcontainer_profile,
    random_hex_128, validate_ntfs_fixed_volume, workspace_profile_name, LocalBuffer, OwnedSid,
    DIR_INHERIT_FLAGS, WORKSPACE_RWX_MASK,
};
use super::windows_acl_plan::{
    apply_initial_workspace_acls, apply_manifest_teardown, apply_pending_deny_targets,
    apply_pending_git_carveout, build_windows_capabilities, build_windows_status_report,
    check_pending_git_carveout, collect_pending_deny_targets, ensure_extra_dir_acl,
    plan_explicit_extra_dirs, AclRollbackGuard, InitialWorkspaceAclPlan,
};
use super::windows_launch::{
    build_safe_batch_command_line, ensure_node_symlink_env, resolve_windows_executable,
    windows_launch_plan, WindowsLaunchPlan,
};
use crate::error::SandboxError;
use corin::core::sync::RwLock as SyncRwLock;
use corin_process::os_job::SuspendedChild;
use corin_process::{JobLimits, ManagedChild, SandboxCapabilities, SandboxPolicy};
use elfin_fs::{create_unique_private_dir_with_rng, strip_verbatim_prefix};
use elfin_ir::{SandboxNetworkMode, SandboxStatusReport};
use elfin_tools::ShellStdio;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{
    DuplicateHandle, SetHandleInformation, DUPLICATE_SAME_ACCESS, ERROR_ACCESS_DENIED,
    ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT,
};
use windows_sys::Win32::NetworkManagement::WindowsFirewall::{
    NetworkIsolationGetAppContainerConfig, NetworkIsolationSetAppContainerConfig,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Isolation::GetAppContainerFolderPath;
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetTokenInformation, TokenAppContainerSid,
    WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid, PSID,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    InitializeProcThreadAttributeList, OpenProcessToken, UpdateProcThreadAttribute,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::System::{
    Com::CoTaskMemFree,
    JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
        QueryInformationJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    },
    Memory::{GetProcessHeap, HeapFree},
};

const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const MAX_WELL_KNOWN_SID_SIZE: usize = 68;

fn validate_ntfs_root(canonical_workspace: &Path) -> Result<(), SandboxError> {
    validate_ntfs_fixed_volume(canonical_workspace).map_err(|err| {
        if err.kind() == io::ErrorKind::Unsupported {
            SandboxError::UnsupportedHost(err.to_string())
        } else {
            SandboxError::Io(err)
        }
    })
}

fn resolve_loopback_exemption(
    config: &InPlaceSandboxConfig,
    sid: &OwnedSid,
    ensure_profile_on_miss: Option<(&Path, &str)>,
) -> Result<bool, SandboxError> {
    if !matches!(
        config.network_mode,
        SandboxNetworkMode::LoopbackProxy { .. }
    ) {
        return Ok(false);
    }
    let mut exempt = is_appcontainer_loopback_exempt(sid).unwrap_or(false);
    if !exempt {
        if let Some((canonical_workspace, profile_name)) = ensure_profile_on_miss {
            let ws_id = workspace_identity_hex(canonical_workspace)?;
            let lease_store = WorkspaceAclLeaseStore::default_store()?;
            let _coord_lock = lease_store.acquire_coord_lock(&ws_id)?;
            let ensured = ensure_appcontainer_profile(profile_name)?;
            if try_add_appcontainer_loopback_exemption(&ensured).is_ok() {
                exempt = is_appcontainer_loopback_exempt(&ensured).unwrap_or(true);
            }
        } else if try_add_appcontainer_loopback_exemption(sid).is_ok() {
            exempt = is_appcontainer_loopback_exempt(sid).unwrap_or(true);
        }
    }
    if !exempt && !config.allow_windows_advisory_proxy {
        let sid_str = sid_to_string(sid)?;
        return Err(SandboxError::windows_loopback_required(
            sid_str.clone(),
            format!(
                "Windows AppContainer loopback proxy requires one-time loopback exemption for SID {sid_str}; run elevated `CheckNetIsolation LoopbackExempt -a -p={sid_str}` or `--sandbox-enable-loopback`, or opt into advisory mode via `--sandbox-allow-advisory-proxy`"
            ),
        ));
    }
    Ok(exempt)
}

/// Fast, side-effect-free Windows AppContainer preflight result (zero NTFS ACL writes).
#[derive(Debug, Clone)]
pub(crate) struct WindowsPreflight {
    pub(crate) canonical_workspace: PathBuf,
    pub(crate) loopback_exempt: bool,
}

/// Validate Windows AppContainer preconditions (workspace safety, NTFS volume, non-symlink `.git`,
/// deterministic AppContainer SID, and optional loopback exemption) WITHOUT mutating any workspace
/// NTFS ACLs.
pub(crate) fn preflight_windows(
    config: &InPlaceSandboxConfig,
) -> Result<WindowsPreflight, SandboxError> {
    config.validate()?;
    let canonical_workspace = validate_workspace_root(&config.workspace_root)?;
    validate_ntfs_root(&canonical_workspace)?;
    if inspect_workspace_git(&canonical_workspace) == WorkspaceGitKind::Symlink {
        return Err(SandboxError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to protect or follow workspace `.git` symlink/reparse point",
        )));
    }
    let profile_name = workspace_profile_name(&canonical_workspace)?;
    let sid = derive_appcontainer_sid(&profile_name)?;
    let loopback_exempt =
        resolve_loopback_exemption(config, &sid, Some((&canonical_workspace, &profile_name)))?;
    Ok(WindowsPreflight {
        canonical_workspace,
        loopback_exempt,
    })
}

/// Active Windows AppContainer in-place workspace sandbox backend.
#[derive(Debug)]
pub struct WindowsInPlaceBackend {
    pub(super) accounting: Option<Accounting>,
    config: InPlaceSandboxConfig,
    canonical_workspace: PathBuf,
    sid: Arc<OwnedSid>,
    loopback_exempt: bool,
    private_tmp: PathBuf,
    scanner: SensitivePathScanner,
    scan_truncated: AtomicBool,
    acl_lease: Option<WorkspaceAclLease>,
    extra_write_dirs: SyncRwLock<Vec<PathBuf>>,
    runtime_roots: Vec<PathBuf>,
    snapshots: super::windows_runtime::RuntimeSnapshots,
    worker: std::sync::OnceLock<PathBuf>,
    cached_local_app_data: std::sync::OnceLock<PathBuf>,
}

impl WindowsInPlaceBackend {
    pub fn open(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        let canonical_workspace = validate_workspace_root(&config.workspace_root)?;
        validate_ntfs_root(&canonical_workspace)?;
        let ws_id = workspace_identity_hex(&canonical_workspace)?;
        let lease_store = WorkspaceAclLeaseStore::default_store()?;
        // Serialize BOTH AppContainer profile creation (Win32 `CreateAppContainerProfile` returns
        // `E_UNEXPECTED` 0x8000ffff under concurrent creation of the same profile name) AND NTFS
        // ACL mutations for this workspace behind the per-workspace OS coordination lock.
        let coord_lock = lease_store.acquire_coord_lock(&ws_id)?;
        let profile_name = workspace_profile_name(&canonical_workspace)?;
        let sid = Arc::new(ensure_appcontainer_profile(&profile_name)?);
        let loopback_exempt = resolve_loopback_exemption(&config, &sid, None)?;

        let acl_lease = lease_store.acquire_lease(&ws_id, &canonical_workspace, &coord_lock)?;

        // Phase 1 (WAL planning — zero NTFS mutations yet): inspect `.git`, scan sensitive paths,
        // select toolchain / extra read dirs, and capture pre-mutation `SE_DACL_PROTECTED` state.
        let scanner = SensitivePathScanner::new(&config.extra_deny_paths);
        let pending_git = check_pending_git_carveout(&canonical_workspace, &sid, scanner.policy())?;
        let scan = scanner.scan(&canonical_workspace)?;
        let pending_denies = collect_pending_deny_targets(&scan.targets, &sid)?;
        // Never mutate NTFS ACLs on auto-discovered host `PATH` installations (`windows_runtime`
        // stages private read-only snapshots for Python/Git/worker on demand; Windows system dirs
        // already grant `ALL APPLICATION PACKAGES` RX). Only explicit `--sandbox-read-dir` paths
        // receive host RX grants.
        let discovered_toolchains = ToolchainDiscovery::discover_default(
            &canonical_workspace,
            &[],
            &config.extra_deny_paths,
            true,
        );
        let (explicit_read_targets, sanitized_extra_writes, explicit_write_targets) =
            plan_explicit_extra_dirs(&canonical_workspace, &config, &sid, scanner.policy());

        // Phase 2 (WAL durability) + Phase 3 (NTFS mutation under `coord_lock` + rollback guard).
        let mut rollback = apply_initial_workspace_acls(
            &lease_store,
            &coord_lock,
            &InitialWorkspaceAclPlan {
                ws_id: &ws_id,
                canonical_workspace: &canonical_workspace,
                sid: &sid,
                pending_git: pending_git.as_ref(),
                pending_denies: &pending_denies,
                explicit_read_targets: &explicit_read_targets,
                explicit_write_targets: &explicit_write_targets,
            },
        )?;

        // 4. Atomic CSPRNG private per-session temp directory granted RWX for AppContainerSid.
        let private_tmp = create_private_session_temp(&sid)?;

        rollback.commit();
        drop(rollback);
        drop(coord_lock);

        Ok(Self {
            accounting: None,
            config,
            canonical_workspace,
            sid,
            loopback_exempt,
            private_tmp,
            scanner,
            scan_truncated: AtomicBool::new(scan.truncated),
            acl_lease: Some(acl_lease),
            extra_write_dirs: SyncRwLock::new(sanitized_extra_writes),
            runtime_roots: discovered_toolchains
                .into_iter()
                .filter(|root| !explicit_read_targets.iter().any(|p| root.starts_with(p)))
                .collect(),
            snapshots: super::windows_runtime::RuntimeSnapshots::default(),
            worker: std::sync::OnceLock::new(),
            cached_local_app_data: std::sync::OnceLock::new(),
        })
    }

    fn runtime(&self) -> super::windows_runtime::Runtime<'_> {
        super::windows_runtime::Runtime {
            sid: &self.sid,
            workspace: &self.canonical_workspace,
            policy: self.scanner.policy(),
            roots: &self.runtime_roots,
            deny: &self.config.extra_deny_paths,
            worker: &self.worker,
            stage_shell_runtimes: self.config.stage_windows_shell_runtimes,
            snapshots: &self.snapshots,
            temp: &self.private_tmp,
        }
    }

    pub(super) fn allow_worker(&self, worker: &Path) -> io::Result<()> {
        self.runtime().allow_worker(worker)
    }

    pub(super) fn verification_parent(&self) -> &Path {
        &self.private_tmp
    }

    pub fn canonical_workspace(&self) -> &Path {
        &self.canonical_workspace
    }

    pub fn config(&self) -> &InPlaceSandboxConfig {
        &self.config
    }

    pub fn ensure_extra_read_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        Ok(ensure_extra_dir_acl(
            &self.canonical_workspace,
            dir,
            false,
            &self.sid,
            &self.config.extra_deny_paths,
            self.acl_lease.as_ref(),
        )?
        .is_some_and(|(_, modified)| modified))
    }

    pub fn ensure_extra_write_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        let Some((canon, modified)) = ensure_extra_dir_acl(
            &self.canonical_workspace,
            dir,
            true,
            &self.sid,
            &self.config.extra_deny_paths,
            self.acl_lease.as_ref(),
        )?
        else {
            return Ok(false);
        };
        let mut writes = self.extra_write_dirs.write();
        if !writes.iter().any(|p| p == &canon) {
            writes.push(canon);
        }
        Ok(modified)
    }

    pub fn status_report(&self) -> SandboxStatusReport {
        build_windows_status_report(
            &self.config,
            self.loopback_exempt,
            self.scan_truncated.load(Ordering::Relaxed),
        )
    }

    pub fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
        build_windows_capabilities(&self.config, self.loopback_exempt, policy)
    }

    /// Re-scan workspace sensitive files, apply any newly needed explicit Deny ACEs, and launch
    /// the child process suspended inside the AppContainer attached to a Corin Win32 Job Object.
    pub fn launch_child_suspended(
        &self,
        cmd: &Command,
        stdio: Option<ShellStdio>,
        verification: Option<&Path>,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        let caps = self.supported_capabilities(policy);
        policy
            .validate_against(caps)
            .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e))?;

        let cwd = match verification {
            None => {
                let writes = self.extra_write_dirs.read().clone();
                resolve_sandbox_cwd_with_extra_writes(cmd, &self.canonical_workspace, &writes)?
            }
            Some(root) => super::windows_runtime::verification_cwd(cmd, &self.private_tmp, root)?,
        };
        let sid = self.sid.as_ref();
        let fast_git =
            check_pending_git_carveout(&self.canonical_workspace, sid, self.scanner.policy())?;
        let mut scan = self.scanner.scan(&self.canonical_workspace)?;
        if let Some(root) = verification {
            let extra = self.scanner.scan(root)?;
            scan.targets.extend(extra.targets);
            scan.truncated |= extra.truncated;
        }
        self.scan_truncated.store(scan.truncated, Ordering::Relaxed);
        let fast_denies = collect_pending_deny_targets(&scan.targets, sid)?;
        if fast_git.is_some() || !fast_denies.is_empty() {
            let apply_dyn = |coord: Option<&elfin_fs::FileLockGuard>| -> io::Result<()> {
                let pending_git = check_pending_git_carveout(
                    &self.canonical_workspace,
                    sid,
                    self.scanner.policy(),
                )?;
                let pending_denies = collect_pending_deny_targets(&scan.targets, sid)?;
                if pending_git.is_none() && pending_denies.is_empty() {
                    return Ok(());
                }
                if let (Some(lease), Some(c)) = (&self.acl_lease, coord) {
                    let mut wal = Vec::with_capacity(
                        usize::from(pending_git.is_some()) + pending_denies.len(),
                    );
                    if let Some((ref git_path, _, added)) = pending_git {
                        wal.push((git_path.clone(), added));
                    }
                    for (path, _, added) in &pending_denies {
                        wal.push((path.clone(), *added));
                    }
                    lease.merge_manifest_with_coord(&wal, c)?;
                }
                let mut dyn_guard = AclRollbackGuard::new(sid);
                apply_pending_deny_targets(&pending_denies, sid, &mut dyn_guard)?;
                apply_pending_git_carveout(pending_git.as_ref(), sid, &mut dyn_guard)?;
                dyn_guard.commit();
                Ok(())
            };
            if let Some(ref lease) = self.acl_lease {
                lease.with_coord_lock(|coord| apply_dyn(Some(coord)))?;
            } else {
                apply_dyn(None)?;
            }
        }

        let mut env_pairs = build_filtered_child_env(cmd, &self.private_tmp);
        apply_host_injected_env(&mut env_pairs, &self.config.proxy_env_vars);
        ensure_appcontainer_local_app_data(&mut env_pairs, &self.sid, &self.cached_local_app_data)?;
        let exe = resolve_windows_executable(cmd.get_program(), &cwd, &env_pairs)?;
        let (exe, line) = match windows_launch_plan(exe) {
            WindowsLaunchPlan::DirectPe { exe, prepend_args } => {
                let exe = self.runtime().prepare_runtime(exe, cmd, &mut env_pairs);
                ensure_node_symlink_env(&exe, &mut env_pairs);
                let line = build_windows_command_line(&exe, &prepend_args, cmd)?;
                (exe, line)
            }
            WindowsLaunchPlan::SafeBatch { cmd_exe, batch_exe } => {
                let line = build_safe_batch_command_line(&cmd_exe, &batch_exe, cmd.get_args())?;
                (cmd_exe, line)
            }
        };
        {
            let writes = self.extra_write_dirs.read();
            elfin_tools::sandbox::bind_workspace_drives(
                &mut env_pairs,
                [&self.canonical_workspace, &self.private_tmp]
                    .into_iter()
                    .chain(&self.config.extra_read_dirs)
                    .chain(writes.iter()),
            );
        }
        let suspended = create_appcontainer_process(AppContainerLaunchParams {
            accounting: self.accounting.as_ref(),
            sid: Arc::clone(&self.sid),
            network_mode: &self.config.network_mode,
            loopback_exempt: self.loopback_exempt,
            exe: &exe,
            line,
            cwd: &cwd,
            env_pairs: &env_pairs,
            stdio,
        })?;
        let managed = ManagedChild::attach_suspended(suspended, limits, true)?;
        Ok((managed, caps))
    }
}

impl Drop for WindowsInPlaceBackend {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.private_tmp);
        if let Some(mut lease) = self.acl_lease.take() {
            if let Ok(LeaseReleaseOutcome::LastOwner {
                manifest,
                coord_lock,
            }) = lease.release()
            {
                if let Some(m) = manifest {
                    let failed = apply_manifest_teardown(&m.entries, &self.sid);
                    let remaining: Vec<_> = failed.into_iter().map(|(entry, _)| entry).collect();
                    let _ = lease.replace_manifest(&remaining, &coord_lock);
                } else {
                    lease.clear_manifest(&coord_lock);
                }
                drop(coord_lock);
            }
        }
    }
}

fn create_private_session_temp(sid: &OwnedSid) -> io::Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|s| !s.is_empty())
        .map(|v| PathBuf::from(v).join("Temp"))
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = create_unique_private_dir_with_rng(&base, "elfin-sbx-win", random_hex_128)?;
    let canon = strip_verbatim_prefix(&dir.canonicalize()?);
    if let Err(err) = ensure_allow_ace(&canon, sid, WORKSPACE_RWX_MASK, DIR_INHERIT_FLAGS) {
        let _ = fs::remove_dir_all(&canon);
        return Err(err);
    }
    Ok(canon)
}

fn ok_bool(v: i32) -> io::Result<()> {
    if v == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct ProcThreadAttributes {
    storage: Vec<usize>,
}

impl ProcThreadAttributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut len = 0usize;
        // SAFETY: Querying required byte size for `count` attributes.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut len);
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut storage = vec![0usize; len.div_ceil(size_of::<usize>())];
            ok_bool(InitializeProcThreadAttributeList(
                storage.as_mut_ptr().cast(),
                count,
                0,
                &mut len,
            ))?;
            Ok(Self { storage })
        }
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }

    /// # Safety
    /// Caller must ensure `data` outlives the subsequent `CreateProcessW` call using `self.ptr()`
    /// and matches the Win32 layout expected for `key`.
    unsafe fn set<T>(&mut self, key: u32, data: &T) -> io::Result<()> {
        // SAFETY: `self.ptr()` points to an initialized attribute list and the caller guarantees
        // `data` remains valid and pinned until `CreateProcessW` returns.
        unsafe {
            ok_bool(UpdateProcThreadAttribute(
                self.ptr(),
                0,
                key as usize,
                std::ptr::from_ref(data).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            ))
        }
    }
}

impl Drop for ProcThreadAttributes {
    fn drop(&mut self) {
        // SAFETY: `self.storage` holds an initialized attribute list.
        unsafe {
            DeleteProcThreadAttributeList(self.ptr());
        }
    }
}

fn create_inheritable_pipe(child_is_reader: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w) = (null_mut(), null_mut());
    // SAFETY: `CreatePipe` populates `r` and `w` on success; ownership transfers to `OwnedHandle`.
    unsafe {
        ok_bool(CreatePipe(&mut r, &mut w, null(), 0))?;
        let r = OwnedHandle::from_raw_handle(r);
        let w = OwnedHandle::from_raw_handle(w);
        let (child_end, parent_end) = if child_is_reader { (r, w) } else { (w, r) };
        ok_bool(SetHandleInformation(
            child_end.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        ))?;
        Ok((child_end, parent_end))
    }
}

fn duplicate_inheritable(handle: HANDLE) -> io::Result<OwnedHandle> {
    let mut dup: HANDLE = null_mut();
    // SAFETY: Duplicates an existing valid handle into the current process with `bInheritHandle = 1`.
    unsafe {
        let cur = GetCurrentProcess();
        ok_bool(DuplicateHandle(
            cur,
            handle,
            cur,
            &mut dup,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(OwnedHandle::from_raw_handle(dup))
    }
}

struct PreparedStdio {
    child_stdin: OwnedHandle,
    child_stdout: OwnedHandle,
    child_stderr: OwnedHandle,
    parent_stdin: Option<File>,
    parent_stdout: Option<File>,
    parent_stderr: Option<File>,
}

fn prepare_stdio(stdio: Option<ShellStdio>) -> io::Result<PreparedStdio> {
    match stdio {
        Some(shell_stdio) => {
            let child_stdin = match shell_stdio.stdin {
                Some(ref f) => duplicate_inheritable(f.as_raw_handle())?,
                None => duplicate_inheritable(ShellStdio::empty_input()?.as_raw_handle())?,
            };
            let child_stdout = duplicate_inheritable(shell_stdio.stdout.as_raw_handle())?;
            let child_stderr = duplicate_inheritable(shell_stdio.stderr.as_raw_handle())?;
            Ok(PreparedStdio {
                child_stdin,
                child_stdout,
                child_stderr,
                parent_stdin: None,
                parent_stdout: None,
                parent_stderr: None,
            })
        }
        None => {
            let (child_stdin, parent_stdin) = create_inheritable_pipe(true)?;
            let (child_stdout, parent_stdout) = create_inheritable_pipe(false)?;
            let (child_stderr, parent_stderr) = create_inheritable_pipe(false)?;
            Ok(PreparedStdio {
                child_stdin,
                child_stdout,
                child_stderr,
                parent_stdin: Some(File::from(parent_stdin)),
                parent_stdout: Some(File::from(parent_stdout)),
                parent_stderr: Some(File::from(parent_stderr)),
            })
        }
    }
}

fn create_well_known_capability_sid(well_known: i32) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_WELL_KNOWN_SID_SIZE];
    let mut size = buf.len() as u32;
    // SAFETY: `buf` has capacity `size` and receives a well-known capability SID.
    unsafe {
        ok_bool(CreateWellKnownSid(
            well_known,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        ))?;
    }
    buf.truncate(size as usize);
    Ok(buf)
}

fn sid_to_string(sid: &OwnedSid) -> io::Result<String> {
    let mut ptr = null_mut();
    // SAFETY: `sid` is a valid Win32 SID owned by `OwnedSid`; `ptr` is freed via `LocalBuffer`.
    unsafe {
        ok_bool(ConvertSidToStringSidW(sid.as_psid(), &mut ptr))?;
        let _guard = LocalBuffer::from_raw(ptr.cast());
        let mut n = 0usize;
        while *ptr.add(n) != 0 {
            n += 1;
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, n)))
    }
}

fn profile_local_app_data(sid: &OwnedSid) -> io::Result<PathBuf> {
    let mut path = null_mut();
    let sid_wide = encode_wide(sid_to_string(sid)?)?;
    // SAFETY: `sid_wide` is NUL-terminated; `path` is freed with `CoTaskMemFree`.
    unsafe {
        let status = GetAppContainerFolderPath(sid_wide.as_ptr(), &mut path);
        if status < 0 || path.is_null() {
            return Err(io::Error::other(format!(
                "cannot locate AppContainer storage folder (0x{:08x})",
                status as u32
            )));
        }
        let mut n = 0usize;
        while *path.add(n) != 0 {
            n += 1;
        }
        let profile = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(path, n)));
        CoTaskMemFree(path.cast());
        profile
            .ancestors()
            .find(|p| {
                p.file_name()
                    .is_some_and(|s| s.eq_ignore_ascii_case("Packages"))
            })
            .and_then(Path::parent)
            .map(Path::to_owned)
            .ok_or_else(|| io::Error::other("invalid AppContainer storage folder path"))
    }
}

fn ensure_appcontainer_local_app_data(
    env_pairs: &mut Vec<(OsString, OsString)>,
    sid: &OwnedSid,
    cache: &std::sync::OnceLock<PathBuf>,
) -> io::Result<()> {
    let storage = if let Some(cached) = cache.get() {
        cached.clone()
    } else {
        let resolved = profile_local_app_data(sid)?;
        let _ = cache.set(resolved.clone());
        resolved
    };
    let os = storage.into_os_string();
    match env_pairs
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("LOCALAPPDATA"))
    {
        Some((_, existing)) => *existing = os,
        None => env_pairs.push((OsString::from("LOCALAPPDATA"), os)),
    }
    Ok(())
}

fn open_process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut raw: HANDLE = null_mut();
    // SAFETY: `process` is a valid handle owned by the caller; `raw` is wrapped in `OwnedHandle`.
    unsafe {
        ok_bool(OpenProcessToken(process, TOKEN_QUERY, &mut raw))?;
        Ok(OwnedHandle::from_raw_handle(raw))
    }
}

fn get_token_info(handle: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<usize>> {
    let mut len = 0u32;
    // SAFETY: First call queries required size; second fills aligned buffer.
    unsafe {
        GetTokenInformation(handle.as_raw_handle(), class, null_mut(), 0, &mut len);
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut data = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        ok_bool(GetTokenInformation(
            handle.as_raw_handle(),
            class,
            data.as_mut_ptr().cast(),
            len,
            &mut len,
        ))?;
        Ok(data)
    }
}

struct AppContainerLaunchParams<'a> {
    accounting: Option<&'a Accounting>,
    sid: Arc<OwnedSid>,
    network_mode: &'a SandboxNetworkMode,
    loopback_exempt: bool,
    exe: &'a Path,
    line: Vec<u16>,
    cwd: &'a Path,
    env_pairs: &'a [(OsString, OsString)],
    stdio: Option<ShellStdio>,
}

fn create_appcontainer_process(params: AppContainerLaunchParams<'_>) -> io::Result<SuspendedChild> {
    let AppContainerLaunchParams {
        accounting,
        sid,
        network_mode,
        loopback_exempt,
        exe,
        mut line,
        cwd,
        env_pairs,
        stdio,
    } = params;
    let mut cap_sid_buffers: Vec<Vec<u8>> = Vec::new();
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = Vec::new();
    let grant_host_network_caps = match network_mode {
        SandboxNetworkMode::Disabled => false,
        SandboxNetworkMode::LoopbackProxy { .. } => !loopback_exempt,
        SandboxNetworkMode::HostUnrestricted => true,
    };
    if grant_host_network_caps {
        let inet = create_well_known_capability_sid(WinCapabilityInternetClientSid)?;
        let priv_net =
            create_well_known_capability_sid(WinCapabilityPrivateNetworkClientServerSid)?;
        cap_sid_buffers.push(inet);
        cap_sid_buffers.push(priv_net);
        for buf in &mut cap_sid_buffers {
            cap_attrs.push(SID_AND_ATTRIBUTES {
                Sid: buf.as_mut_ptr().cast(),
                Attributes: SE_GROUP_ENABLED,
            });
        }
    }

    let security = SECURITY_CAPABILITIES {
        AppContainerSid: sid.as_psid(),
        Capabilities: if cap_attrs.is_empty() {
            null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        },
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    let prepared = prepare_stdio(stdio)?;
    let handles = [
        prepared.child_stdin.as_raw_handle(),
        prepared.child_stdout.as_raw_handle(),
        prepared.child_stderr.as_raw_handle(),
    ];

    let mut attrs = ProcThreadAttributes::new(2)?;
    let env_block = encode_windows_env_block(env_pairs)?;
    let wide_cwd = encode_wide(cwd)?;
    let wide_app = encode_wide(exe)?;

    // SAFETY: `security`, `cap_attrs`, `cap_sid_buffers`, `handles`, `attrs`, `line`, `env_block`,
    // `wide_cwd`, and `wide_app` all stay pinned and live until after `CreateProcessW` returns.
    unsafe {
        attrs.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &security)?;
        attrs.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;

        let mut start: STARTUPINFOEXW = zeroed();
        start.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        start.StartupInfo.hStdInput = handles[0];
        start.StartupInfo.hStdOutput = handles[1];
        start.StartupInfo.hStdError = handles[2];
        start.lpAttributeList = attrs.ptr();

        let mut info = zeroed();
        ok_bool(CreateProcessW(
            wide_app.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW,
            env_block.as_ptr().cast(),
            wide_cwd.as_ptr(),
            &start.StartupInfo,
            &mut info,
        ))
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("AppContainer CreateProcessW `{}`: {e}", exe.display()),
            )
        })?;

        let child = SuspendedChild {
            process: OwnedHandle::from_raw_handle(info.hProcess),
            thread: OwnedHandle::from_raw_handle(info.hThread),
            pid: info.dwProcessId,
            stdin: prepared.parent_stdin,
            stdout: prepared.parent_stdout,
            stderr: prepared.parent_stderr,
            lease: Some(Arc::clone(&sid) as Arc<dyn Send + Sync>),
        };

        drop(attrs);
        drop(prepared.child_stdin);
        drop(prepared.child_stdout);
        drop(prepared.child_stderr);
        drop(cap_attrs);
        drop(cap_sid_buffers);

        // Verify the suspended process actually received our exact AppContainer SID.
        let tok = open_process_token(child.process.as_raw_handle())?;
        let token_ac = get_token_info(&tok, TokenAppContainerSid)?;
        let actual_sid =
            (*token_ac.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer;
        if actual_sid.is_null() || EqualSid(actual_sid, sid.as_psid()) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "launched child process did not receive expected AppContainer SID",
            ));
        }

        // Both handles are owned and live. Join the observer while the verified
        // child is still suspended, before Corin attaches its restrictive job.
        if let Some(job) = accounting {
            ok_bool(AssignProcessToJobObject(
                job.0.as_raw_handle(),
                child.process.as_raw_handle(),
            ))?;
        }
        Ok(child)
    }
}

/// RAII guard for `NetworkIsolationGetAppContainerConfig` allocations: frees each individual
/// `Sid` pointer and then the `SID_AND_ATTRIBUTES` array via `HeapFree(GetProcessHeap(), 0, ...)`.
struct AppContainerConfigGuard {
    ptr: *mut SID_AND_ATTRIBUTES,
    count: u32,
}

impl AppContainerConfigGuard {
    fn as_slice(&self) -> &[SID_AND_ATTRIBUTES] {
        if self.ptr.is_null() || self.count == 0 {
            &[]
        } else {
            // SAFETY: `ptr` points to `count` valid `SID_AND_ATTRIBUTES` entries returned by Win32.
            unsafe { std::slice::from_raw_parts(self.ptr, self.count as usize) }
        }
    }

    fn contains_sid(&self, sid: PSID) -> bool {
        if sid.is_null() {
            return false;
        }
        self.as_slice().iter().any(|entry| {
            // SAFETY: `entry.Sid` and `sid` are valid Win32 SIDs when non-null.
            !entry.Sid.is_null() && unsafe { EqualSid(entry.Sid, sid) } != 0
        })
    }
}

impl Drop for AppContainerConfigGuard {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        // SAFETY: `NetworkIsolationGetAppContainerConfig` allocates each `Sid` and the array on
        // the process heap; each `Sid` must be freed before freeing the array.
        unsafe {
            let heap = GetProcessHeap();
            for entry in std::slice::from_raw_parts(self.ptr, self.count as usize) {
                if !entry.Sid.is_null() {
                    HeapFree(heap, 0, entry.Sid.cast());
                }
            }
            HeapFree(heap, 0, self.ptr.cast());
        }
        self.ptr = null_mut();
        self.count = 0;
    }
}

fn get_loopback_exempt_config() -> io::Result<AppContainerConfigGuard> {
    let (mut count, mut ptr) = (0u32, null_mut());
    // SAFETY: Output pointers are valid; returned memory is owned by `AppContainerConfigGuard`.
    let status = unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut ptr) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(AppContainerConfigGuard { ptr, count })
}

/// Read-only probe returning `true` iff `sid` is registered in the Windows WFP loopback exemption list.
pub fn is_appcontainer_loopback_exempt(sid: &OwnedSid) -> io::Result<bool> {
    Ok(get_loopback_exempt_config()?.contains_sid(sid.as_psid()))
}

fn try_add_appcontainer_loopback_exemption(sid: &OwnedSid) -> io::Result<()> {
    let psid = sid.as_psid();
    if psid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot add null AppContainer SID to loopback exemption list",
        ));
    }
    let guard = get_loopback_exempt_config()?;
    if guard.contains_sid(psid) {
        return Ok(());
    }
    let existing = guard.as_slice();
    let mut updated = Vec::with_capacity(existing.len() + 1);
    updated.extend(existing.iter().copied().filter(|e| !e.Sid.is_null()));
    updated.push(SID_AND_ATTRIBUTES {
        Sid: psid,
        Attributes: 0,
    });
    // SAFETY: All `Sid` pointers inside `updated` stay live (`guard` + caller's `OwnedSid`) across the call.
    let status =
        unsafe { NetworkIsolationSetAppContainerConfig(updated.len() as u32, updated.as_ptr()) };
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "NetworkIsolationSetAppContainerConfig returned ERROR_ACCESS_DENIED",
        )),
        other => Err(io::Error::from_raw_os_error(other as i32)),
    }
}

fn derive_workspace_sid(workspace: &Path) -> io::Result<OwnedSid> {
    let canonical_ws = strip_verbatim_prefix(&workspace.canonicalize()?);
    derive_appcontainer_sid(&workspace_profile_name(&canonical_ws)?)
}

/// Derive the deterministic per-workspace Windows AppContainer SID string (`S-1-15-2-...`).
pub fn workspace_appcontainer_sid_string_windows(workspace: &Path) -> io::Result<String> {
    sid_to_string(&derive_workspace_sid(workspace)?)
}

/// Probe whether the deterministic AppContainer SID for `workspace` is loopback-exempt.
pub fn is_workspace_loopback_exempt_windows(workspace: &Path) -> io::Result<bool> {
    is_appcontainer_loopback_exempt(&derive_workspace_sid(workspace)?)
}

/// Register the deterministic per-workspace AppContainer SID in Windows WFP loopback exemptions.
pub fn enable_workspace_loopback_exemption_windows(
    workspace: &Path,
) -> Result<String, SandboxError> {
    let canonical_ws = validate_workspace_root(workspace)?;
    validate_ntfs_root(&canonical_ws)?;
    let ws_id = workspace_identity_hex(&canonical_ws)?;
    let lease_store = WorkspaceAclLeaseStore::default_store()?;
    let _coord_lock = lease_store.acquire_coord_lock(&ws_id)?;
    let sid = ensure_appcontainer_profile(&workspace_profile_name(&canonical_ws)?)?;
    let sid_str = sid_to_string(&sid)?;
    try_add_appcontainer_loopback_exemption(&sid).map_err(|err| {
        if err.kind() == io::ErrorKind::PermissionDenied {
            SandboxError::windows_loopback_required(
                sid_str.clone(),
                format!("enabling Windows AppContainer loopback exemption requires Administrator privileges; re-run elevated or execute: CheckNetIsolation LoopbackExempt -a -p={sid_str}"),
            )
        } else {
            SandboxError::Io(err)
        }
    })?;
    Ok(sid_str)
}

/// Per-sandbox job with no inherited handles, policy or launch capability.
#[derive(Debug)]
pub(super) struct Accounting(OwnedHandle);
impl Accounting {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: null security attributes and name. Take sole ownership of
        // the fresh handle only after confirming successful creation.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(OwnedHandle::from_raw_handle(job)))
        }
    }
    pub(super) fn counts(&self) -> io::Result<(u32, u32)> {
        // SAFETY: the class, output struct and buffer length agree. The
        // owned handle remains borrowed until the synchronous query returns.
        unsafe {
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = zeroed();
            ok_bool(QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            ))?;
            Ok((info.TotalProcesses, info.ActiveProcesses))
        }
    }
}
