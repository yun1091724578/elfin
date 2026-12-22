//! Opt-in, monotonic offsets relative to a single handler invocation.
//! A handler may run several commands (e.g. baseline verification).
use corin::core::sync::Mutex;
use std::{future::Future, io::Write, sync::Arc, time::Instant};

tokio::task_local! {
    static TRACE: Arc<Trace>;
}

pub(super) struct Trace {
    start: Instant,
    marks: Mutex<Vec<(&'static str, u64)>>,
}

impl Trace {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            marks: Mutex::new(Vec::new()),
        }
    }

    fn at(&self, stage: &'static str, now: Instant) {
        self.marks
            .lock()
            .push((stage, now.duration_since(self.start).as_micros() as u64));
    }

    pub(super) fn mark(&self, stage: &'static str) {
        self.at(stage, Instant::now());
    }
}

pub(super) fn stamp(trace: Option<&Trace>, label: &'static str) {
    if let Some(trace) = trace {
        trace.mark(label);
    }
}

pub(super) fn current() -> Option<Arc<Trace>> {
    TRACE.try_with(Arc::clone).ok()
}

pub(super) fn mark(stage: &'static str) {
    let _ = TRACE.try_with(|trace| trace.mark(stage));
}

pub(super) fn deadline(deadline: tokio::time::Instant) {
    let _ = TRACE.try_with(|trace| trace.at("deadline", deadline.into_std()));
}

pub(crate) async fn observe<T>(
    run: Option<&str>,
    call: &str,
    handler: impl Future<Output = T>,
) -> T {
    let trace = Arc::new(Trace::new());
    let result = TRACE.scope(trace.clone(), handler).await;
    trace.mark("handler_done");
    let record = serde_json::json!({
        "run_id": run, "tool_call_id": call, "offsets_us": &*trace.marks.lock()
    });
    let _ = writeln!(std::io::stderr().lock(), "elfin.shell_io {record}");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn trace_follows_task_and_blocking_worker_but_not_unrelated_tasks() {
        let trace = Arc::new(Trace::new());
        TRACE
            .scope(trace.clone(), async {
                mark("queue");
                let shared = current().unwrap();
                tokio::task::spawn_blocking(move || {
                    assert!(current().is_none());
                    shared.mark("worker");
                })
                .await
                .unwrap();
                mark("returned");
            })
            .await;
        assert!(current().is_none());
        let marks = trace.marks.lock();
        assert_eq!(
            marks.iter().map(|p| p.0).collect::<Vec<_>>(),
            ["queue", "worker", "returned"]
        );
        assert!(marks.windows(2).all(|w| w[0].1 <= w[1].1));
    }

    #[tokio::test]
    async fn live_timeout_marks_the_real_cleanup_path() {
        use crate::shell::{execute_shell, ShellOutput, ShellRunContext};
        use crate::{config::ToolsPluginConfig, sandbox::WorkspaceSandbox};
        use corin::core::CancelToken;
        let ws = WorkspaceSandbox::new(std::env::temp_dir()).unwrap();
        let cfg = ToolsPluginConfig::default().with_shell(true);
        let cancel = CancelToken::new();
        let trace = Arc::new(Trace::new());
        #[cfg(windows)]
        let args = serde_json::json!({"command":"ping.exe","argv":["-n","6","127.0.0.1"],"timeout_ms":200});
        #[cfg(not(windows))]
        let args = serde_json::json!({"command":"sleep","argv":["5"],"timeout_ms":200});
        let ctx = ShellRunContext {
            sandbox: &ws,
            cfg: &cfg,
            shell_sandbox: None,
            bg_procs: None,
            session_id: None,
            cancel: &cancel,
        };
        TRACE
            .scope(
                trace.clone(),
                execute_shell(ctx, args, None, ShellOutput::Display(None)),
            )
            .await;
        let marks = trace.marks.lock();
        let stages: Vec<_> = marks.iter().map(|m| m.0).collect();
        assert_eq!(
            stages,
            [
                "deadline",
                "spawn_queued",
                "spawn_worker",
                "spawned",
                "timeout_observed",
                "cleanup_queued",
                "cleanup_worker",
                "terminate_returned",
                "outputs_read",
                "files_released"
            ]
        );
        assert!(marks[4].1 >= marks[0].1);
        assert!(marks[1..].windows(2).all(|w| w[0].1 <= w[1].1));
    }

    #[test]
    fn identical_total_overrun_can_come_from_different_stages() {
        let labels = [
            "spawned",
            "timeout_observed",
            "cleanup_worker",
            "reaped",
            "outputs_read",
        ];
        for delayed in 0..labels.len() {
            let trace = Trace::new();
            let mut now = trace.start;
            for (index, label) in labels.iter().enumerate() {
                if index == 1 {
                    now = now.max(trace.start + Duration::from_secs(60));
                }
                if index == delayed {
                    now += Duration::from_millis(if index == 0 { 98_973 } else { 38_973 });
                }
                trace.at(label, now);
            }
            let marks = trace.marks.lock();
            assert_eq!(marks.last().unwrap().1, 98_973_000);
            let first_late = marks.iter().position(|(_, us)| *us > 60_000_000);
            assert_eq!(first_late, Some(delayed));
        }
    }
}
