#![allow(unsafe_code)]
//! Audited Win32 unelevated AppContainer in-place workspace OS sandbox backend.
//!
//! Launches children suspended inside a per-workspace Win32 AppContainer with explicit
//! `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, attaches
//! them to a Corin Win32 Job Object (`ManagedChild::attach_suspended`) with UI restrictions and
//! configured RAM/process limits, verifies `TokenAppContainerSid`, and resumes via `launch_managed`.

use super::config::{build_windows_command_line, encode_windows_env_block, InPlaceSandboxConfig};
use super::policy::{
    apply_host_injected_env, build_filtered_child_env, inspect_workspace_git, resolve_sandbox_cwd,
    validate_workspace_root, SensitivePathScanner, ToolchainDiscovery, WorkspaceGitKind,
};
use super::windows_acl::{
    apply_sensitive_deny_aces, apply_toolchain_rx_aces, derive_appcontainer_sid, encode_wide,
    ensure_allow_ace, ensure_appcontainer_profile, ensure_readonly_carveout_ace,
    ensure_readonly_file_carveout_ace, random_hex_128, validate_ntfs_fixed_volume,
    workspace_profile_name, AclRollbackGuard, LocalBuffer, OwnedSid, DIR_INHERIT_FLAGS,
    TOOLCHAIN_RX_MASK, WORKSPACE_RWX_MASK,
};
use crate::error::SandboxError;
use corin_process::os_job::SuspendedChild;
use corin_process::{JobLimits, ManagedChild, SandboxCapabilities, SandboxPolicy};
use elfin_fs::{create_unique_private_dir_with_rng, strip_verbatim_prefix, user_home_dir};
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
use elfin_tools::ShellStdio;
use std::ffi::{c_void, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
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

const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const MAX_WELL_KNOWN_SID_SIZE: usize = 68;

/// Active Windows AppContainer in-place workspace sandbox backend.
#[derive(Debug)]
pub struct WindowsInPlaceBackend {
    config: InPlaceSandboxConfig,
    canonical_workspace: PathBuf,
    sid: Arc<OwnedSid>,
    loopback_exempt: bool,
    private_tmp: PathBuf,
    scanner: SensitivePathScanner,
    scan_truncated: AtomicBool,
}

impl WindowsInPlaceBackend {
    pub fn open(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        let canonical_workspace = validate_workspace_root(&config.workspace_root)?;

        validate_ntfs_fixed_volume(&canonical_workspace).map_err(|err| {
            if err.kind() == io::ErrorKind::Unsupported {
                SandboxError::UnsupportedHost(err.to_string())
            } else {
                SandboxError::Io(err)
            }
        })?;
        let profile_name = workspace_profile_name(&canonical_workspace)?;
        let sid = Arc::new(ensure_appcontainer_profile(&profile_name)?);

        let loopback_exempt = if matches!(
            config.network_mode,
            SandboxNetworkMode::LoopbackProxy { .. }
        ) {
            let mut exempt = is_appcontainer_loopback_exempt(sid.as_psid()).unwrap_or(false);
            if !exempt && try_add_appcontainer_loopback_exemption(sid.as_psid()).is_ok() {
                exempt = is_appcontainer_loopback_exempt(sid.as_psid()).unwrap_or(true);
            }
            if !exempt && !config.allow_windows_advisory_proxy {
                let sid_str = sid_to_string(sid.as_psid())?;
                return Err(SandboxError::windows_loopback_required(
                    sid_str.clone(),
                    format!(
                        "Windows AppContainer loopback proxy requires one-time loopback exemption for SID {sid_str}; run elevated `CheckNetIsolation LoopbackExempt -a -p={sid_str}` or `--sandbox-enable-loopback`, or opt into advisory mode via `--sandbox-allow-advisory-proxy`"
                    ),
                ));
            }
            exempt
        } else {
            false
        };

        let mut rollback = AclRollbackGuard::new(sid.as_psid());

        // 1. Standing inheritable Modify (RWX + DELETE, no WRITE_DAC/WRITE_OWNER) on workspace root.
        if ensure_allow_ace(
            &canonical_workspace,
            sid.as_psid(),
            WORKSPACE_RWX_MASK,
            DIR_INHERIT_FLAGS,
        )? {
            rollback.record(canonical_workspace.clone());
        }

        // 2. Read-only carve-out on `.git` (dir OR regular file; refuse symlinks) followed by
        // explicit Deny ACEs on every scanned sensitive path.
        let scanner = SensitivePathScanner::new(&config.extra_deny_paths);
        protect_git_entry_readonly(
            &canonical_workspace,
            sid.as_psid(),
            scanner.policy(),
            Some(&mut rollback),
        )?;
        let scan = scanner.scan(&canonical_workspace)?;
        apply_sensitive_deny_aces(&scan.targets, sid.as_psid(), Some(&mut rollback))?;

        // 3. Idempotent RX ACEs on discovered user-profile toolchain roots (bounded by entry
        // budget so giant SDK trees never stall startup) and explicit `extra_read_dirs`.
        let discovered_toolchains = ToolchainDiscovery::discover_default(
            &canonical_workspace,
            &[],
            &config.extra_deny_paths,
            true,
        );
        apply_toolchain_rx_aces(
            &discovered_toolchains,
            sid.as_psid(),
            scanner.policy(),
            true,
            &mut rollback,
        );
        if !config.extra_read_dirs.is_empty() {
            let home = user_home_dir();
            let explicit_reads = ToolchainDiscovery::sanitize_extra_read_dirs(
                &canonical_workspace,
                &config.extra_read_dirs,
                &config.extra_deny_paths,
                home.as_deref(),
                true,
            );
            apply_toolchain_rx_aces(
                &explicit_reads,
                sid.as_psid(),
                scanner.policy(),
                false,
                &mut rollback,
            );
        }

        // 4. Atomic CSPRNG private per-session temp directory granted RWX for AppContainerSid.
        let private_tmp = create_private_session_temp(&sid)?;

        rollback.commit();

        Ok(Self {
            config,
            canonical_workspace,
            sid,
            loopback_exempt,
            private_tmp,
            scanner,
            scan_truncated: AtomicBool::new(scan.truncated),
        })
    }

    pub fn canonical_workspace(&self) -> &Path {
        &self.canonical_workspace
    }

    pub fn config(&self) -> &InPlaceSandboxConfig {
        &self.config
    }

    pub fn ensure_extra_read_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        let home = user_home_dir();
        let safe = ToolchainDiscovery::sanitize_extra_read_dirs(
            &self.canonical_workspace,
            &[dir.to_path_buf()],
            &self.config.extra_deny_paths,
            home.as_deref(),
            true,
        );
        let Some(canon) = safe.into_iter().next() else {
            return Ok(false);
        };
        Ok(ensure_allow_ace(
            &canon,
            self.sid.as_psid(),
            TOOLCHAIN_RX_MASK,
            DIR_INHERIT_FLAGS,
        )?)
    }

    pub fn status_report(&self) -> SandboxStatusReport {
        let (mut enforcement, network_isolated, mut gaps) = match self.config.network_mode {
            SandboxNetworkMode::Disabled => (SandboxEnforcementLevel::Full, true, Vec::new()),
            SandboxNetworkMode::LoopbackProxy { .. } if self.loopback_exempt => (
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
        if self.scan_truncated.load(Ordering::Relaxed) {
            gaps.push("sensitive_scan_truncated".to_string());
            enforcement = SandboxEnforcementLevel::Partial;
        }
        SandboxStatusReport {
            mode: SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".to_string(),
            enforcement,
            network_isolated,
            sensitive_paths_masked: true,
            memory_limit_bytes: self.config.memory_limit_bytes.map(|n| n as u64),
            max_processes: self.config.active_process_limit,
            gaps,
        }
    }

    pub fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
        let network_isolated = match self.config.network_mode {
            SandboxNetworkMode::Disabled => true,
            SandboxNetworkMode::LoopbackProxy { .. } => self.loopback_exempt,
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

    /// Re-scan workspace sensitive files, apply any newly needed explicit Deny ACEs, and launch
    /// the child process suspended inside the AppContainer attached to a Corin Win32 Job Object.
    pub fn launch_child_suspended(
        &self,
        cmd: &Command,
        stdio: Option<ShellStdio>,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        let caps = self.supported_capabilities(policy);
        policy
            .validate_against(caps)
            .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e))?;

        let cwd = resolve_sandbox_cwd(cmd, &self.canonical_workspace)?;
        protect_git_entry_readonly(
            &self.canonical_workspace,
            self.sid.as_psid(),
            self.scanner.policy(),
            None,
        )?;
        let scan = self.scanner.scan(&self.canonical_workspace)?;
        self.scan_truncated.store(scan.truncated, Ordering::Relaxed);
        apply_sensitive_deny_aces(&scan.targets, self.sid.as_psid(), None)?;

        let mut env_pairs = build_filtered_child_env(cmd, &self.private_tmp);
        apply_host_injected_env(&mut env_pairs, &self.config.proxy_env_vars);
        ensure_appcontainer_local_app_data(&mut env_pairs, self.sid.as_psid())?;
        let exe = resolve_windows_executable(cmd.get_program(), &env_pairs)?;
        let suspended = create_appcontainer_process(AppContainerLaunchParams {
            sid: Arc::clone(&self.sid),
            network_mode: &self.config.network_mode,
            loopback_exempt: self.loopback_exempt,
            exe: &exe,
            cmd,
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
    }
}

fn protect_git_entry_readonly(
    canonical_workspace: &Path,
    sid: PSID,
    policy: &elfin_ir::SensitivePathPolicy,
    rollback: Option<&mut AclRollbackGuard>,
) -> io::Result<()> {
    // If `.git` itself is explicitly denied by `extra_deny_paths`, let `apply_sensitive_deny_aces`
    // apply full Deny instead of read-only RX.
    if policy
        .check_path(".git")
        .is_some_and(|hit| hit.kind == elfin_ir::SensitivePathMatchKind::ExtraDeny)
    {
        return Ok(());
    }
    let git_path = canonical_workspace.join(".git");
    match inspect_workspace_git(canonical_workspace) {
        WorkspaceGitKind::Absent => Ok(()),
        WorkspaceGitKind::Directory => {
            let mut_res = ensure_readonly_carveout_ace(&git_path, sid)?;
            if let Some(rb) = rollback {
                rb.record_mutation(git_path, mut_res);
            }
            Ok(())
        }
        WorkspaceGitKind::File => {
            let mut_res = ensure_readonly_file_carveout_ace(&git_path, sid)?;
            if let Some(rb) = rollback {
                rb.record_mutation(git_path, mut_res);
            }
            Ok(())
        }
        WorkspaceGitKind::Symlink => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to protect or follow workspace `.git` symlink/reparse point",
        )),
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
    if let Err(err) = ensure_allow_ace(&canon, sid.as_psid(), WORKSPACE_RWX_MASK, DIR_INHERIT_FLAGS)
    {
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

    unsafe fn set<T>(&mut self, key: u32, data: &T) -> io::Result<()> {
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

fn open_inheritable_nul_reader() -> io::Result<OwnedHandle> {
    let nul = OpenOptions::new().read(true).open("NUL")?;
    duplicate_inheritable(nul.as_raw_handle())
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
                None => open_inheritable_nul_reader()?,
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

fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut ptr = null_mut();
    // SAFETY: `sid` is a valid Win32 SID; `ptr` is freed via `LocalBuffer`.
    unsafe {
        ok_bool(ConvertSidToStringSidW(sid, &mut ptr))?;
        let _guard = LocalBuffer(ptr.cast());
        let mut n = 0usize;
        while *ptr.add(n) != 0 {
            n += 1;
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, n)))
    }
}

fn profile_local_app_data(sid: PSID) -> io::Result<PathBuf> {
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(ptr: *mut c_void);
    }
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
    sid: PSID,
) -> io::Result<()> {
    let storage = profile_local_app_data(sid)?;
    if let Some((_, existing)) = env_pairs.iter_mut().find(|(k, _)| {
        k.to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("LOCALAPPDATA"))
    }) {
        *existing = storage.into_os_string();
    } else {
        env_pairs.push((OsString::from("LOCALAPPDATA"), storage.into_os_string()));
    }
    Ok(())
}

fn resolve_windows_executable(
    program: &OsStr,
    env_pairs: &[(OsString, OsString)],
) -> io::Result<PathBuf> {
    let raw = Path::new(program);
    let pathext_val = env_pairs
        .iter()
        .find(|(k, _)| {
            k.to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("PATHEXT"))
        })
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var_os("PATHEXT"))
        .unwrap_or_else(|| OsString::from(".EXE;.COM;.BAT;.CMD"));
    let exts: Vec<String> = pathext_val
        .to_string_lossy()
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if raw.is_absolute() || raw.components().count() > 1 {
        if let Some(found) = try_resolve_candidate(raw, &exts) {
            return Ok(strip_verbatim_prefix(&found));
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("executable not found: {}", raw.display()),
        ));
    }

    let path_val = env_pairs
        .iter()
        .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();

    for dir in std::env::split_paths(&path_val) {
        if !dir.is_absolute() {
            continue;
        }
        if let Some(found) = try_resolve_candidate(&dir.join(raw), &exts) {
            return Ok(strip_verbatim_prefix(&found));
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "executable `{}` not found on absolute PATH entries",
            raw.display()
        ),
    ))
}

fn try_resolve_candidate(candidate: &Path, exts: &[String]) -> Option<PathBuf> {
    if candidate.is_file() {
        return Some(
            candidate
                .canonicalize()
                .unwrap_or_else(|_| candidate.to_path_buf()),
        );
    }
    if candidate.extension().is_none() {
        for ext in exts {
            let mut os = candidate.as_os_str().to_os_string();
            os.push(ext);
            let with_ext = PathBuf::from(os);
            if with_ext.is_file() {
                return Some(with_ext.canonicalize().unwrap_or(with_ext));
            }
        }
    }
    None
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
    sid: Arc<OwnedSid>,
    network_mode: &'a SandboxNetworkMode,
    loopback_exempt: bool,
    exe: &'a Path,
    cmd: &'a Command,
    cwd: &'a Path,
    env_pairs: &'a [(OsString, OsString)],
    stdio: Option<ShellStdio>,
}

fn create_appcontainer_process(params: AppContainerLaunchParams<'_>) -> io::Result<SuspendedChild> {
    let AppContainerLaunchParams {
        sid,
        network_mode,
        loopback_exempt,
        exe,
        cmd,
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
    let mut line = build_windows_command_line(exe, cmd)?;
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

        Ok(child)
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn GetProcessHeap() -> HANDLE;
    fn HeapFree(h_heap: HANDLE, dw_flags: u32, lp_mem: *const c_void) -> i32;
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
pub fn is_appcontainer_loopback_exempt(sid: PSID) -> io::Result<bool> {
    Ok(get_loopback_exempt_config()?.contains_sid(sid))
}

fn try_add_appcontainer_loopback_exemption(sid: PSID) -> io::Result<()> {
    if sid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot add null AppContainer SID to loopback exemption list",
        ));
    }
    let guard = get_loopback_exempt_config()?;
    if guard.contains_sid(sid) {
        return Ok(());
    }
    let existing = guard.as_slice();
    let mut updated = Vec::with_capacity(existing.len() + 1);
    updated.extend(existing.iter().copied().filter(|e| !e.Sid.is_null()));
    updated.push(SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: 0,
    });
    // SAFETY: All `Sid` pointers inside `updated` stay live (`guard` + caller's `sid`) across the call.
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
    sid_to_string(derive_workspace_sid(workspace)?.as_psid())
}

/// Probe whether the deterministic AppContainer SID for `workspace` is loopback-exempt.
pub fn is_workspace_loopback_exempt_windows(workspace: &Path) -> io::Result<bool> {
    is_appcontainer_loopback_exempt(derive_workspace_sid(workspace)?.as_psid())
}

/// Register the deterministic per-workspace AppContainer SID in Windows WFP loopback exemptions.
pub fn enable_workspace_loopback_exemption_windows(
    workspace: &Path,
) -> Result<String, SandboxError> {
    let canonical_ws = validate_workspace_root(workspace)?;
    validate_ntfs_fixed_volume(&canonical_ws).map_err(|err| {
        if err.kind() == io::ErrorKind::Unsupported {
            SandboxError::UnsupportedHost(err.to_string())
        } else {
            SandboxError::Io(err)
        }
    })?;
    let sid = ensure_appcontainer_profile(&workspace_profile_name(&canonical_ws)?)?;
    let sid_str = sid_to_string(sid.as_psid())?;
    try_add_appcontainer_loopback_exemption(sid.as_psid()).map_err(|err| {
        if err.kind() == io::ErrorKind::PermissionDenied {
            SandboxError::windows_loopback_required(
                sid_str.clone(),
                format!(
                    "enabling Windows AppContainer loopback exemption requires Administrator privileges; re-run elevated or execute: CheckNetIsolation LoopbackExempt -a -p={sid_str}"
                ),
            )
        } else {
            SandboxError::Io(err)
        }
    })?;
    Ok(sid_str)
}
