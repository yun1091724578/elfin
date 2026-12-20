//! Local, opt-in diagnostics. Never insert tracing data into model messages or wire payloads.
use std::io::Write;
use std::time::Instant;

pub(crate) struct ShellStage {
    started: Instant,
    run: String,
    call: String,
    phase: &'static str,
}

impl ShellStage {
    pub(crate) fn start(name: &str, run: &str, call: &str, phase: &'static str) -> Option<Self> {
        if name != "shell"
            || std::env::var_os("ELFIN_SHELL_TIMING").as_deref() != Some(std::ffi::OsStr::new("1"))
        {
            return None;
        }
        Some(Self {
            started: Instant::now(),
            run: run.to_owned(),
            call: call.to_owned(),
            phase,
        })
    }

    pub(super) fn label(&mut self, phase: &'static str) {
        self.phase = phase;
    }
}

impl Drop for ShellStage {
    fn drop(&mut self) {
        let record = serde_json::json!({
            "run_id": self.run, "tool_call_id": self.call,
            "phase": self.phase, "us": self.started.elapsed().as_micros() as u64,
        });
        let _ = writeln!(std::io::stderr().lock(), "elfin.shell {record}");
    }
}
