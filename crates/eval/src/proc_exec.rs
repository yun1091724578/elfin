//! Bounded synchronous subprocess execution for `elfin-eval` with OS Job Object / process-tree
//! termination on timeout and capped stdout/stderr capture.

use corin_process::{sandbox::launch_managed, DefaultProcessLauncher, JobLimits, SandboxPolicy};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static EVAL_PROC_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_CAPTURE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DISK_SAFETY_CAP: u64 = 2 * MAX_CAPTURE_BYTES;
const POLL_INTERVAL: Duration = Duration::from_millis(25);

struct TempIoFiles {
    out_path: PathBuf,
    err_path: PathBuf,
}

impl TempIoFiles {
    fn create() -> std::io::Result<(Self, File, File)> {
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        for _ in 0..32 {
            let seq = EVAL_PROC_SEQ.fetch_add(1, Ordering::Relaxed);
            let out_path = dir.join(format!("elfin_eval_{pid}_{seq}_out.tmp"));
            let err_path = dir.join(format!("elfin_eval_{pid}_{seq}_err.tmp"));
            let out_f = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            let err_f = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&err_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = std::fs::remove_file(&out_path);
                    continue;
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&out_path);
                    return Err(e);
                }
            };
            return Ok((Self { out_path, err_path }, out_f, err_f));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique eval temp output files",
        ))
    }
}

impl Drop for TempIoFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.out_path);
        let _ = std::fs::remove_file(&self.err_path);
    }
}

fn read_bounded_file(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let failure = |err| format!("read capture {}: {err}", path.display());
    let mut buf = Vec::new();
    File::open(path)
        .map_err(failure)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(failure)?;
    if buf.len() as u64 > cap {
        return Err(format!("output exceeded capture limit ({cap} bytes)"));
    }
    Ok(buf)
}

fn combined_temp_output_bytes(temp_files: &TempIoFiles) -> u64 {
    let out_len = std::fs::metadata(&temp_files.out_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let err_len = std::fs::metadata(&temp_files.err_path)
        .map(|m| m.len())
        .unwrap_or(0);
    out_len.saturating_add(err_len)
}

/// Run a synchronous `Command` under a wall-clock `timeout`. On timeout,
/// [`corin_process::ManagedChild`] terminates and reaps the subprocess tree.
pub(crate) fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<Output, String> {
    run_command_with_timeout_and_cap(cmd, timeout, MAX_CAPTURE_BYTES, MAX_DISK_SAFETY_CAP, label)
}

fn run_command_with_timeout_and_cap(
    cmd: &mut Command,
    timeout: Duration,
    capture_cap: u64,
    disk_cap: u64,
    label: &str,
) -> Result<Output, String> {
    let (temp_files, out_file, err_file) =
        TempIoFiles::create().map_err(|e| format!("{label}: create temp io files: {e}"))?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));

    let (mut guard, _) = launch_managed(
        cmd,
        &DefaultProcessLauncher,
        &SandboxPolicy::default(),
        JobLimits::default(),
    )
    .map_err(|e| format!("{label}: spawn failed: {e}"))?;

    let deadline = Instant::now() + timeout;
    let status: ExitStatus = loop {
        match guard.try_wait() {
            Ok(Some(st)) => {
                if combined_temp_output_bytes(&temp_files) > disk_cap {
                    return Err(format!(
                        "{label}: output exceeded safety cap ({disk_cap} bytes)"
                    ));
                }
                break st;
            }
            Ok(None) => {
                if combined_temp_output_bytes(&temp_files) > disk_cap {
                    guard.terminate_and_reap();
                    return Err(format!(
                        "{label}: output exceeded safety cap ({disk_cap} bytes)"
                    ));
                }
                let now = Instant::now();
                if now >= deadline {
                    guard.terminate_and_reap();
                    return Err(format!("{label} timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep((deadline - now).min(POLL_INTERVAL));
            }
            Err(e) => {
                guard.terminate_and_reap();
                return Err(format!("{label}: poll child failed: {e}"));
            }
        }
    };

    let stdout = read_bounded_file(&temp_files.out_path, capture_cap)
        .map_err(|e| format!("{label}: {e}"))?;
    let stderr = read_bounded_file(&temp_files.err_path, capture_cap)
        .map_err(|e| format!("{label}: {e}"))?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_requires_a_complete_read() {
        let (files, out, err) = TempIoFiles::create().unwrap();
        drop((out, err));
        std::fs::write(&files.out_path, b"data").unwrap();
        assert_eq!(read_bounded_file(&files.out_path, 4).unwrap(), b"data");
        assert!(read_bounded_file(&files.out_path, 3).is_err());
        std::fs::remove_file(&files.out_path).unwrap();
        assert!(read_bounded_file(&files.out_path, 4).is_err());
    }

    #[test]
    fn eval_command_captures_stdout_and_stderr_separately() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/D", "/C", "(echo out)&(echo err) 1>&2"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo out; echo err >&2"]);
            c
        };
        let output =
            run_command_with_timeout(&mut cmd, Duration::from_secs(5), "stdio-test").unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.trim_ascii_end(), b"out");
        assert_eq!(output.stderr.trim_ascii_end(), b"err");
    }

    #[test]
    fn eval_command_times_out_and_terminates_hanging_child() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping -n 10 127.0.0.1 >nul"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 10"]);
            c
        };
        let started = Instant::now();
        let err = run_command_with_timeout(&mut cmd, Duration::from_millis(200), "hang-test")
            .expect_err("sleeping child must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn eval_command_aborts_when_output_exceeds_disk_safety_cap() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args([
                "/C",
                "for /L %i in (1,1,500) do @echo 1234567890123456789012345678901234567890",
            ]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "i=0; while [ $i -lt 500 ]; do echo 1234567890123456789012345678901234567890; i=$((i+1)); done"]);
            c
        };
        let err = run_command_with_timeout_and_cap(
            &mut cmd,
            Duration::from_secs(10),
            1024,
            4096,
            "cap-test",
        )
        .expect_err("excessive output must trip disk safety cap");
        assert!(err.contains("output exceeded safety cap"), "{err}");
    }
}
