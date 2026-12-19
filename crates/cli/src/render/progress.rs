//! Per-run display state. Only the tools service owns and queries child processes.
use crate::tool_display::clamp_banner_line;
use elfin_engine::{AgentEvent, AssistantMessageEvent};
use elfin_ir::{ContentBlock, ToolResultDetails};
use std::collections::HashMap;
use std::time::Instant;

#[derive(Default)]
pub(super) struct Progress {
    active: Vec<ActiveCall>,
    pending_ids: HashMap<String, String>,
    processes: HashMap<String, ProcessReport>,
    waiting_for_model: Option<Instant>,
    pub(super) last_print: Option<Instant>,
}

const MAX_TAIL_BYTES: usize = 16 * 1024;

struct ActiveCall {
    id: String,
    name: String,
    proc_id: Option<String>,
    started: Instant,
    output: Option<Output>,
    tail_bytes: Vec<u8>,
}

struct ProcessReport {
    checked: Instant,
    output: Option<Output>,
}

#[derive(Clone, Copy)]
struct Output {
    bytes: usize,
    received: Instant,
}

fn proc_id(args: &serde_json::Value) -> Option<&str> {
    let id = args.get("proc_id")?.as_str()?;
    let seq = id.strip_prefix("proc_")?;
    (!seq.is_empty() && seq.len() <= 20 && seq.bytes().all(|b| b.is_ascii_digit())).then_some(id)
}

impl Progress {
    fn remember_proc(&mut self, id: &str, name: &str, args: &serde_json::Value) {
        if matches!(name, "proc_poll" | "proc_kill") {
            if let Some(pid) = proc_id(args) {
                self.pending_ids.insert(id.to_owned(), pid.to_owned());
            }
        }
    }

    pub(super) fn waiting_for_model(&self) -> Option<Instant> {
        self.active.is_empty().then_some(self.waiting_for_model)?
    }

    /// Return `(label, last_n_lines)` for the single primary active tool with live output,
    /// preferring the most recently updated `shell` / `proc_start` call.
    pub(super) fn primary_tail_lines(
        &self,
        max_lines: usize,
        max_cols: usize,
    ) -> Option<(String, Vec<String>)> {
        if max_lines == 0 || max_cols == 0 {
            return None;
        }
        let best = self
            .active
            .iter()
            .filter(|c| !c.tail_bytes.is_empty())
            .max_by_key(|c| {
                let is_shell = matches!(c.name.as_str(), "shell" | "proc_start");
                let ts = c.output.map(|o| o.received);
                (is_shell, ts)
            })?;
        let text = String::from_utf8_lossy(&best.tail_bytes);
        let clean = crate::markdown::sanitize_terminal_text(&text);
        let mut lines: Vec<String> = clean
            .lines()
            .map(str::trim_end)
            .filter(|l| !l.trim().is_empty())
            .map(|l| clamp_banner_line(l, max_cols))
            .collect();
        if lines.is_empty() {
            return None;
        }
        if lines.len() > max_lines {
            let start = lines.len() - max_lines;
            lines.drain(..start);
        }
        Some((best.name.clone(), lines))
    }

    pub(super) fn observe(&mut self, event: &AgentEvent, now: Instant) {
        match event {
            AgentEvent::TurnStarted { .. } => {
                self.waiting_for_model = Some(now);
                self.pending_ids.clear();
            }
            AgentEvent::ModelEvent { event, .. } => match event {
                AssistantMessageEvent::ToolCallEnd {
                    id,
                    name,
                    arguments,
                    ..
                } => {
                    self.remember_proc(id, name, arguments);
                }
                AssistantMessageEvent::Done { message, .. } => {
                    self.waiting_for_model = None;
                    // Some providers only deliver tool arguments in the final message.
                    for block in &message.content {
                        if let ContentBlock::ToolCall {
                            id,
                            name,
                            arguments,
                            ..
                        } = block
                        {
                            self.remember_proc(id, name, arguments);
                        }
                    }
                }
                AssistantMessageEvent::TextDelta { .. }
                | AssistantMessageEvent::ThinkingDelta { .. } => {
                    self.waiting_for_model = None;
                }
                _ => {}
            },
            AgentEvent::ToolCallStarted {
                tool_call_id, name, ..
            } => {
                self.waiting_for_model = None;
                self.active.push(ActiveCall {
                    id: tool_call_id.clone(),
                    name: clamp_banner_line(crate::tool_display::sanitize_line(name).trim(), 40),
                    proc_id: self.pending_ids.remove(tool_call_id),
                    started: now,
                    output: None,
                    tail_bytes: Vec::new(),
                });
            }
            AgentEvent::ToolCallOutputDelta {
                tool_call_id,
                delta,
                ..
            } if !delta.is_empty() => {
                if let Some(call) = self.active.iter_mut().find(|c| c.id == *tool_call_id) {
                    let prev = call.output.map_or(0, |o| o.bytes);
                    call.output = Some(Output {
                        bytes: prev.saturating_add(delta.len()),
                        received: now,
                    });
                    call.tail_bytes.extend_from_slice(delta.as_bytes());
                    if call.tail_bytes.len() > MAX_TAIL_BYTES {
                        let excess = call.tail_bytes.len() - MAX_TAIL_BYTES;
                        let drop_to = call.tail_bytes[excess..]
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|rel| excess + rel + 1)
                            .unwrap_or(excess);
                        call.tail_bytes.drain(..drop_to);
                    }
                }
            }
            AgentEvent::ToolCallFinished {
                result, metadata, ..
            } => {
                self.active.retain(|c| c.id != result.tool_call_id);
                self.pending_ids.remove(&result.tool_call_id);
                if !matches!(
                    result.tool_name.as_str(),
                    "proc_start" | "proc_poll" | "proc_kill"
                ) {
                    return;
                }
                if let Some(ToolResultDetails::BackgroundProcess {
                    proc_id,
                    running,
                    stdout_bytes,
                    stderr_bytes,
                    ..
                }) = ToolResultDetails::from_metadata(metadata.as_ref())
                {
                    if !running {
                        self.processes.remove(&proc_id);
                        return;
                    }
                    let report = self.processes.entry(proc_id).or_insert(ProcessReport {
                        checked: now,
                        output: None,
                    });
                    report.checked = now;
                    let bytes = stdout_bytes
                        .unwrap_or(0)
                        .saturating_add(stderr_bytes.unwrap_or(0));
                    if bytes > 0 {
                        report.output = Some(Output {
                            bytes,
                            received: now,
                        });
                    }
                }
            }
            AgentEvent::TurnWithdrawn { .. }
            | AgentEvent::RunCompleted { .. }
            | AgentEvent::RunFailed { .. }
            | AgentEvent::RunCancelled { .. }
            | AgentEvent::RunBudgetExceeded { .. } => *self = Self::default(),
            _ => {}
        }
    }

    pub(super) fn line(&self, now: Instant, plain: bool) -> Option<String> {
        let age = |instant| now.saturating_duration_since(instant).as_secs();
        if plain && self.last_print.is_some_and(|t| age(t) < 15) {
            return None;
        }
        let Some(call) = self.active.first() else {
            let elapsed = age(self.waiting_for_model?);
            return (elapsed >= 5).then(|| format!("waiting for model · {elapsed}s"));
        };
        let elapsed = age(call.started);
        if plain && elapsed < 3 {
            return None;
        }
        let mut line = call.name.clone();
        if let Some(id) = &call.proc_id {
            line.push_str(&format!(" {id}"));
        }
        if self.active.len() > 1 {
            line.push_str(&format!(" (+{})", self.active.len() - 1));
        }
        line.push_str(&format!(" · {elapsed}s"));
        let report = call.proc_id.as_ref().and_then(|id| self.processes.get(id));
        if let Some(report) = report {
            line.push_str(&format!(" · running {}s ago", age(report.checked)));
        }
        if let Some(out) = call.output.or_else(|| report.and_then(|r| r.output)) {
            line.push_str(&format!(
                " · {} B received {}s ago",
                out.bytes,
                age(out.received)
            ));
        } else if elapsed >= 3 {
            line.push_str(" · waiting for result");
        }
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::ResolvedUiMode, render::Renderer, TerminalIo};
    use corin::core::{BoxFuture, CancelToken};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;

    fn start(id: &str, name: &str) -> AgentEvent {
        AgentEvent::ToolCallStarted {
            turn: 1,
            tool_call_id: id.into(),
            name: name.into(),
        }
    }

    fn finish(id: &str, name: &str, metadata: Option<serde_json::Value>) -> AgentEvent {
        AgentEvent::ToolCallFinished {
            turn: 1,
            result: elfin_ir::ToolResultMessage {
                tool_call_id: id.into(),
                tool_name: name.into(),
                content: vec![],
                context_blocks: vec![],
                check: None,
                is_error: false,
                timestamp: 1,
            },
            metadata,
        }
    }

    #[test]
    fn parallel_calls_track_only_their_own_output_and_ignore_late_deltas() {
        let mut state = Progress::default();
        let base = Instant::now();
        let at = |s| base + Duration::from_secs(s);
        state.observe(&start("a", "read_file"), at(0));
        state.observe(&start("b", "shell\n\x1b[31m"), at(1));
        let delta = AgentEvent::ToolCallOutputDelta {
            turn: 1,
            tool_call_id: "b".into(),
            name: "shell".into(),
            stream: elfin_ir::ToolOutputStreamKind::Stderr,
            delta: "secret".into(),
        };
        state.observe(&delta, at(2));
        state.observe(&delta, at(4));
        assert_eq!(
            state.line(at(5), false).unwrap(),
            "read_file (+1) · 5s · waiting for result"
        );
        state.observe(&finish("a", "read_file", None), at(6));
        assert_eq!(
            state.line(at(7), false).unwrap(),
            "shell · 6s · 12 B received 3s ago"
        );
        state.observe(&finish("b", "shell", None), at(8));
        state.observe(&delta, at(9));
        assert!(state.line(at(10), false).is_none());
    }

    #[test]
    fn empty_poll_updates_the_check_time_but_does_not_invent_new_output() {
        let mut state = Progress::default();
        let base = Instant::now();
        let at = |s| base + Duration::from_secs(s);
        let report = |bytes, running| {
            finish(
                "old",
                "proc_poll",
                Some(serde_json::json!({
                    "kind":"background_process", "proc_id":"proc_3", "running":running,
                    "stdout_bytes":bytes, "stderr_bytes":0
                })),
            )
        };
        state.observe(&report(29, true), at(1));
        state.observe(&report(0, true), at(56));
        state.remember_proc(
            "wait",
            "proc_poll",
            &serde_json::json!({"proc_id":"proc_3"}),
        );
        state.observe(&start("wait", "proc_poll"), at(57));
        assert_eq!(
            state.line(at(62), false).unwrap(),
            "proc_poll proc_3 · 5s · running 6s ago · 29 B received 61s ago"
        );
        state.observe(&report(0, false), at(63));
        assert!(state.processes.is_empty());
        assert!(!state.line(at(64), false).unwrap().contains("running"));
        assert!(proc_id(&serde_json::json!({"proc_id":"proc_3\nsecret"})).is_none());
    }

    #[derive(Default)]
    struct Capture {
        out: Mutex<String>,
        err: Mutex<String>,
        prompt: AtomicBool,
    }

    impl TerminalIo for Capture {
        fn is_tty(&self) -> bool {
            true
        }
        fn write_out(&self, text: &str) {
            self.out.lock().unwrap().push_str(text);
        }
        fn write_err(&self, text: &str) {
            self.err.lock().unwrap().push_str(text);
        }
        fn flush(&self) {}
        fn prompt_active(&self) -> bool {
            self.prompt.load(Ordering::Acquire)
        }
        fn read_line(&self, _: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[test]
    fn plain_progress_is_throttled_stderr_only_and_json_never_gets_ticks() {
        for mode in [ResolvedUiMode::Cli, ResolvedUiMode::Json] {
            let io = Arc::new(Capture::default());
            let renderer = Renderer::new(io.clone(), mode, false, false, false);
            let mut turn = renderer.start_turn();
            let base = Instant::now();
            turn.progress.observe(&start("a", "shell"), base);
            for sec in [0, 1, 2, 3, 4, 17, 18] {
                turn.paint_progress(base + Duration::from_secs(sec));
            }
            assert!(io.out.lock().unwrap().is_empty());
            let err = io.err.lock().unwrap();
            if mode == ResolvedUiMode::Json {
                assert!(err.is_empty());
            } else {
                assert_eq!(err.lines().count(), 2);
                assert!(err.contains("shell · 3s") && err.contains("shell · 18s"));
                assert!(!err.contains('\x1b'));
            }
        }
    }

    #[test]
    fn tui_waits_for_input_to_finish_and_clears_live_status_on_cancellation() {
        let io = Arc::new(Capture::default());
        let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
        let mut turn = renderer.start_turn();
        let base = Instant::now();
        turn.progress
            .observe(&AgentEvent::TurnStarted { turn: 1 }, base);
        turn.paint_progress(base + Duration::from_secs(4));
        io.prompt.store(true, Ordering::Release);
        turn.paint_progress(base + Duration::from_secs(6));
        assert!(io.out.lock().unwrap().is_empty());
        io.prompt.store(false, Ordering::Release);
        turn.paint_progress(base + Duration::from_secs(7));
        assert!(io.out.lock().unwrap().contains("waiting for model"));
        let result = serde_json::from_value(serde_json::json!({
            "session_id":"s", "run_id":"r", "status":"cancelled", "turns":1,
            "tool_calls":0, "usage":{}
        }))
        .unwrap();
        turn.on_event(&elfin_ir::AgentEventEnvelope {
            v: 1,
            seq: 2,
            ts_ms: 2,
            session_id: "s".into(),
            run_id: "r".into(),
            event: AgentEvent::RunCancelled {
                result,
                partial: None,
            },
        });
        turn.paint_progress(base + Duration::from_secs(10));
        let out = io.out.lock().unwrap();
        assert!(
            out.ends_with("\r\x1b[J\x1b[?25h\n  [cancelled]\n"),
            "{out:?}"
        );
    }
}
