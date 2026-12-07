//! Bounded synchronous subprocess execution for `elfin-eval` with OS Job Object / process-tree
//! termination on timeout and capped stdout/stderr capture.

use cordis_process::{JobLimits, ManagedChild};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static EVAL_PROC_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_CAPTURE_BYTES: u64 = 16 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Single pinned production `std::process::Command::spawn()` call site for `elfin-eval`
/// (tracked by `xtask arch`).
fn spawn_eval_child(cmd: &mut Command) -> std::io::Result<Child> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()
}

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

fn read_bounded_file(path: &Path) -> Vec<u8> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let _ = f.take(MAX_CAPTURE_BYTES).read_to_end(&mut buf);
    buf
}

/// Run a synchronous `Command` to completion under a wall-clock `timeout`, attaching it to a
/// [`ManagedChild`] Job Object / process group so a timed-out subprocess tree is terminated and
/// reaped rather than hanging `elfin-eval`.
pub(crate) fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<Output, String> {
    let (temp_files, out_file, err_file) =
        TempIoFiles::create().map_err(|e| format!("{label}: create temp io files: {e}"))?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));

    let child = spawn_eval_child(cmd).map_err(|e| format!("{label}: spawn failed: {e}"))?;
    let mut guard = ManagedChild::attach(child, JobLimits::default())
        .map_err(|e| format!("{label}: attach ManagedChild: {e}"))?;

    let deadline = Instant::now() + timeout;
    let status: ExitStatus = loop {
        match guard.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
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

    let stdout = read_bounded_file(&temp_files.out_path);
    let stderr = read_bounded_file(&temp_files.err_path);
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
}
