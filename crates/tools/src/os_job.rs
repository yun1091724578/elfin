//! Shared zero-dependency OS process-tree, environment-filtering, and resource-limit primitives
//! reused by both the `shell` tool and the generic T3 out-of-process worker supervisor.
//!
//! Intentionally free of any `tools@1` domain coupling so this module can move verbatim into a
//! standalone `rust-cordis-process` crate alongside `remote/{wire,transport,supervisor}.rs`.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(unix)]
use std::time::Duration;

/// Optional OS-enforced resource caps applied to a Windows Job Object (best-effort on Unix).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobLimits {
    /// Combined virtual/committed memory cap in bytes across all processes in the job.
    pub job_memory_limit_bytes: Option<usize>,
    /// Maximum number of simultaneously active processes in the job (worker + descendants).
    pub active_process_limit: Option<u32>,
}

impl JobLimits {
    pub fn has_explicit_limits(&self) -> bool {
        self.job_memory_limit_bytes.is_some() || self.active_process_limit.is_some()
    }
}

#[cfg(windows)]
mod win_job {
    use super::JobLimits;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    pub(crate) const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
    pub(crate) const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    pub(crate) const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    pub(crate) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    /// RAII wrapper around a Win32 Job Object configured with `KILL_ON_JOB_CLOSE` plus optional
    /// memory and active-process caps.
    pub(crate) struct WinJobHandle(*mut c_void);

    // SAFETY: Win32 kernel HANDLEs are process-global opaque handles safe to transfer across
    // threads; exclusive ownership is enforced by the containing RAII guard.
    unsafe impl Send for WinJobHandle {}

    impl WinJobHandle {
        pub(crate) fn create(limits: JobLimits) -> io::Result<Self> {
            // SAFETY: NULL attributes and NULL name create an unnamed private Job Object.
            let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Self(handle);
            let mut info = JobObjectExtendedLimitInformation::default();
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mem) = limits.job_memory_limit_bytes {
                if mem > 0 {
                    flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                    info.job_memory_limit = mem;
                }
            }
            if let Some(procs) = limits.active_process_limit {
                if procs > 0 {
                    flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                    info.basic_limit_information.active_process_limit = procs;
                }
            }
            info.basic_limit_information.limit_flags = flags;
            // SAFETY: `info` matches Win32 `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` layout exactly.
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        pub(crate) fn assign(&self, child: &Child) -> io::Result<()> {
            let proc_handle = child.as_raw_handle();
            // SAFETY: Both handles are valid live kernel handles.
            let ok = unsafe { AssignProcessToJobObject(self.0, proc_handle) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub(crate) fn terminate(&self) {
            // SAFETY: Terminates every process (including detached descendants) assigned to the job.
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for WinJobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Releases owned Job Object handle; `KILL_ON_JOB_CLOSE` kills remaining members.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn job_extended_info_size() -> usize {
        std::mem::size_of::<JobObjectExtendedLimitInformation>()
    }
}

#[cfg(windows)]
pub(crate) use win_job::WinJobHandle;

/// Unified RAII child-process guard shared by `shell` and `WorkerSupervisor`:
/// - Binds child + all detached descendants to a Windows Job Object (`KILL_ON_JOB_CLOSE` +
///   optional [`JobLimits`]) or a Unix process group;
/// - Fails closed on Windows when explicit [`JobLimits`] were requested but the OS rejected
///   Job Object creation or assignment;
/// - Supports both non-blocking `terminate_fast()` (safe to invoke without waiting on `child.wait`)
///   and full `terminate_and_reap()` (invoked on OS/blocking threads or on `Drop`).
pub(crate) struct ManagedChild {
    child: Option<Child>,
    #[cfg(windows)]
    job: Option<WinJobHandle>,
}

impl ManagedChild {
    /// Wrap a freshly spawned `Child` with a Windows Job Object enforcing `limits`.
    /// If `limits.has_explicit_limits()` is `true` and Windows rejects Job Object creation or
    /// assignment, terminates the child and fails closed with an I/O error.
    pub(crate) fn attach(mut child: Child, limits: JobLimits) -> io::Result<Self> {
        #[cfg(windows)]
        let job = match WinJobHandle::create(limits) {
            Ok(j) => match j.assign(&child) {
                Ok(()) => Some(j),
                Err(e) if limits.has_explicit_limits() => {
                    kill_process_tree(&mut child);
                    return Err(io::Error::new(
                        e.kind(),
                        format!("failed to assign process to Win32 Job Object with explicit limits: {e}"),
                    ));
                }
                Err(_) => None,
            },
            Err(e) if limits.has_explicit_limits() => {
                kill_process_tree(&mut child);
                return Err(io::Error::new(
                    e.kind(),
                    format!("failed to create Win32 Job Object with explicit limits: {e}"),
                ));
            }
            Err(_) => None,
        };
        #[cfg(not(windows))]
        let _ = limits;

        Ok(Self {
            child: Some(child),
            #[cfg(windows)]
            job,
        })
    }

    pub(crate) fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => match child.try_wait()? {
                Some(status) => {
                    #[cfg(unix)]
                    signal_process_group(child.id(), 9);
                    self.child = None;
                    // Drop the Windows Job Object right away so any lingering background descendant
                    // holding redirected stdout/stderr handles is terminated immediately.
                    #[cfg(windows)]
                    {
                        self.job.take();
                    }
                    Ok(Some(status))
                }
                None => Ok(None),
            },
            None => Ok(None),
        }
    }

    /// Non-blocking emergency termination of the process tree (safe to invoke from async/sync paths
    /// without waiting for `child.wait()`). Leaves `child` in place so a subsequent
    /// `terminate_and_reap()` (or `Drop`) can reap the OS process entry cleanly.
    pub(crate) fn terminate_fast(&mut self) {
        #[cfg(windows)]
        {
            if let Some(job) = self.job.as_ref() {
                job.terminate();
                return;
            }
        }
        if let Some(child) = self.child.as_mut() {
            #[cfg(unix)]
            signal_process_group(child.id(), 9);
            let _ = child.kill();
        }
    }

    /// Terminate the entire process tree and synchronously reap the OS child handle.
    /// Must only be invoked on a dedicated OS/blocking thread or inside `Drop`.
    pub(crate) fn terminate_and_reap(&mut self) {
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                job.terminate();
                drop(job);
                if let Some(mut child) = self.child.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return;
            }
        }
        if let Some(mut child) = self.child.take() {
            kill_process_tree(&mut child);
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.terminate_and_reap();
    }
}

#[cfg(unix)]
fn signal_process_group(pid: u32, sig: i32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if let Ok(pgid) = i32::try_from(pid) {
        if pgid > 0 {
            // SAFETY: Standard POSIX `kill(-pgid, sig)` targeting the dedicated child process group.
            unsafe {
                let _ = kill(-pgid, sig);
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn kill_process_tree(child: &mut Child) {
    let pid = child.id().to_string();
    let taskkill = std::env::var_os("SystemRoot")
        .filter(|s| !s.is_empty())
        .map(|root| {
            std::path::PathBuf::from(root)
                .join("System32")
                .join("taskkill.exe")
        })
        .unwrap_or_else(|| std::path::PathBuf::from("taskkill"));
    let _ = Command::new(taskkill)
        .args(["/PID", &pid, "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
pub(crate) fn kill_process_tree(child: &mut Child) {
    signal_process_group(child.id(), 15);
    for _ in 0..10 {
        if let Ok(Some(_)) = child.try_wait() {
            signal_process_group(child.id(), 9);
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    signal_process_group(child.id(), 9);
    let _ = child.kill();
    let _ = child.wait();
}

/// Returns `true` for environment variable names likely to hold credentials or secrets.
pub(crate) fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "PRIVATE",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

pub(crate) fn is_allowed_env_name(name: &OsStr, allowlist: &[String]) -> bool {
    let Some(s) = name.to_str() else {
        return false;
    };
    if is_sensitive_env_name(s) {
        return false;
    }
    if s.starts_with("LC_") {
        return true;
    }
    allowlist.iter().any(|allowed| {
        if cfg!(windows) {
            allowed.eq_ignore_ascii_case(s)
        } else {
            allowed == s
        }
    })
}

/// Clear inherited parent environment by default and forward only safe allowlisted variables.
pub(crate) fn apply_filtered_env(cmd: &mut Command, inherit_all: bool, allowlist: &[String]) {
    if inherit_all {
        return;
    }
    cmd.env_clear();
    for (k, v) in std::env::vars_os() {
        if is_allowed_env_name(&k, allowlist) {
            cmd.env(k, v);
        }
    }
}

/// Strip Windows extended-length verbatim path prefixes (`\\?\` / `\\?\UNC\`) for compatibility
/// with subprocesses and shells that reject verbatim current directories.
#[cfg(windows)]
pub(crate) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn win32_job_object_struct_size_matches_abi() {
        let expected_size = if cfg!(target_pointer_width = "64") {
            144
        } else {
            112
        };
        assert_eq!(win_job::job_extended_info_size(), expected_size);
    }

    #[test]
    fn sensitive_env_filter_blocks_secrets_and_allows_safe_vars() {
        let allow = vec!["PATH".to_string(), "DEEPSEEK_API_KEY".to_string()];
        assert!(is_allowed_env_name(OsStr::new("PATH"), &allow));
        assert!(is_allowed_env_name(OsStr::new("LC_MESSAGES"), &allow));
        assert!(!is_allowed_env_name(OsStr::new("DEEPSEEK_API_KEY"), &allow));
        assert!(!is_allowed_env_name(OsStr::new("GITHUB_TOKEN"), &allow));
        assert!(!is_allowed_env_name(
            OsStr::new("AWS_SECRET_ACCESS_KEY"),
            &allow
        ));
        assert!(!is_allowed_env_name(OsStr::new("DB_PASSWORD"), &allow));
    }
}
