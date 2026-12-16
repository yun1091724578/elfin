use crate::access::{SandboxEscalationApplier, SandboxEscalationChoice};
use crate::editor::{
    display_width, flush_coordinated, inspect_folds_crossterm, read_prompt_crossterm_with_prefill,
    read_secret_line_crossterm, read_single_approval_key_crossterm, select_menu_crossterm,
    watch_interrupt_crossterm, watch_interrupt_or_steer_crossterm, write_stderr_coordinated,
    write_stdout_coordinated, FoldInspectEntry, LiveControlSync, PromptOutcome, PromptReadParams,
};
use crate::markdown::sanitize_terminal_text;
use corin::core::sync::{Condvar, Mutex};
use corin::core::{run_blocking_io, BlockingError};
use corin::core::{BoxFuture, CancelToken};
use elfin_contracts::{approval_cancelled_error, ApprovalDecision, ApprovalProvider};
use elfin_ir::ApprovalRequest;
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub trait TerminalIo: Send + Sync {
    fn is_tty(&self) -> bool;
    fn write_out(&self, text: &str);
    fn write_err(&self, text: &str);
    fn flush(&self);
    fn read_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>>;

    /// Write untrusted text to stdout after stripping ANSI/CSI/OSC escapes, bare CR, control
    /// bytes, Bidi overrides, and Unicode Tag characters. Prefer this over raw [`Self::write_out`]
    /// for all non-ANSI-styled output so terminal injection is prevented by construction.
    fn write_out_sanitized(&self, text: &str) {
        self.write_out(&sanitize_terminal_text(text));
    }

    /// Write untrusted text to stderr after stripping ANSI/CSI/OSC escapes, bare CR, control
    /// bytes, Bidi overrides, and Unicode Tag characters.
    fn write_err_sanitized(&self, text: &str) {
        self.write_err(&sanitize_terminal_text(text));
    }

    fn read_secret_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        self.read_line(cancel)
    }

    fn read_prompt(
        &self,
        prompt_prefix: &str,
        _mode_hint: &str,
        _history: &[String],
        _slash_cmds: &[(&'static str, &'static str)],
        _workspace_files: &[String],
        cancel: CancelToken,
    ) -> BoxFuture<Result<PromptOutcome, String>> {
        self.write_out(prompt_prefix);
        self.flush();
        let fut = self.read_line(cancel);
        Box::pin(async move {
            match fut.await? {
                Some(line) => Ok(PromptOutcome::Submit(line)),
                None => Ok(PromptOutcome::Eof),
            }
        })
    }

    fn read_approval_key(&self, cancel: CancelToken) -> BoxFuture<Result<Option<char>, String>> {
        let fut = self.read_line(cancel);
        Box::pin(async move {
            match fut.await? {
                Some(line) => Ok(line.trim().chars().next()),
                None => Ok(None),
            }
        })
    }

    fn select_menu(
        &self,
        _title: &str,
        _items: &[String],
        _cancel: CancelToken,
    ) -> BoxFuture<Result<Option<usize>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn inspect_folds(
        &self,
        _title: &str,
        _entries: Vec<FoldInspectEntry>,
        _cancel: CancelToken,
    ) -> BoxFuture<Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn watch_interrupt(&self, _cancel: CancelToken, _stop: Arc<AtomicBool>) -> BoxFuture<()> {
        Box::pin(async {})
    }

    fn watch_live_control(
        &self,
        cancel: CancelToken,
        stop: Arc<AtomicBool>,
        _steer_tx: tokio::sync::mpsc::UnboundedSender<String>,
    ) -> BoxFuture<()> {
        self.watch_interrupt(cancel, stop)
    }

    /// A prompt owns the live line. Skip transient repaints until it yields.
    fn prompt_active(&self) -> bool {
        false
    }

    fn set_interrupt_watch_paused(&self, _paused: bool) {}

    fn wait_interrupt_watch_not_in_raw(&self) {}

    fn take_pending_steer_draft(&self) -> Option<String> {
        None
    }

    fn set_prompt_prefill(&self, _draft: Option<String>) {}
}

struct InterruptWatchPauseGuard {
    io: Arc<dyn TerminalIo>,
}

impl InterruptWatchPauseGuard {
    async fn pause(io: Arc<dyn TerminalIo>, cancel: CancelToken) -> Self {
        io.set_interrupt_watch_paused(true);
        // Construct the RAII guard before awaiting so cancellation/drop always unpauses.
        let guard = Self {
            io: Arc::clone(&io),
        };
        let _ = run_blocking_io(cancel, move |_| {
            io.wait_interrupt_watch_not_in_raw();
        })
        .await;
        guard
    }
}

impl Drop for InterruptWatchPauseGuard {
    fn drop(&mut self) {
        self.io.set_interrupt_watch_paused(false);
    }
}

#[derive(Debug, Default)]
pub struct StdTerminalIo {
    interrupt_paused: Arc<AtomicBool>,
    watcher_in_raw: Arc<(Mutex<bool>, Condvar)>,
    stdin_lock: Arc<Mutex<()>>,
    pending_steer_draft: Arc<Mutex<Option<String>>>,
    prompt_prefill: Arc<Mutex<Option<String>>>,
}

impl StdTerminalIo {
    pub fn new() -> Self {
        Self::default()
    }
}

fn strip_ansi_width(s: &str) -> usize {
    let mut plain = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for esc in chars.by_ref() {
                if esc == 'm' {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    display_width(&plain)
}

impl TerminalIo for StdTerminalIo {
    fn is_tty(&self) -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }

    fn write_out(&self, text: &str) {
        write_stdout_coordinated(text);
    }

    fn write_err(&self, text: &str) {
        write_stderr_coordinated(text);
    }

    fn flush(&self) {
        flush_coordinated();
    }

    fn read_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        Box::pin(async move {
            match run_blocking_io(cancel, |_| {
                let mut line = String::new();
                match io::stdin().read_line(&mut line) {
                    Ok(0) => Ok(None),
                    Ok(_) => Ok(Some(line)),
                    Err(err) => Err(err.to_string()),
                }
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg),
                ) => Err(msg),
                Err(BlockingError::Failed(msg)) => Err(msg),
            }
        })
    }

    fn read_prompt(
        &self,
        prompt_prefix: &str,
        mode_hint: &str,
        history: &[String],
        slash_cmds: &[(&'static str, &'static str)],
        workspace_files: &[String],
        cancel: CancelToken,
    ) -> BoxFuture<Result<PromptOutcome, String>> {
        if !self.is_tty() {
            self.write_out(prompt_prefix);
            self.flush();
            let fut = self.read_line(cancel);
            return Box::pin(async move {
                match fut.await? {
                    Some(line) => Ok(PromptOutcome::Submit(line)),
                    None => Ok(PromptOutcome::Eof),
                }
            });
        }
        let prefix = prompt_prefix.to_string();
        let prompt_cols = strip_ansi_width(prompt_prefix) as u16;
        let hint = mode_hint.to_string();
        let hist = history.to_vec();
        let cmds = slash_cmds.to_vec();
        let files = workspace_files.to_vec();
        let initial_draft = self.prompt_prefill.lock().take();
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                let _stdin_guard = stdin_lock.lock();
                read_prompt_crossterm_with_prefill(
                    &PromptReadParams {
                        prompt_prefix: &prefix,
                        prompt_cols,
                        mode_hint: &hint,
                        history: &hist,
                        slash_cmds: &cmds,
                        workspace_files: &files,
                        initial_draft: initial_draft.as_deref(),
                    },
                    c,
                )
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg),
                ) => Err(msg),
                Err(BlockingError::Failed(msg)) => Err(msg),
            }
        })
    }

    fn read_secret_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        if !self.is_tty() {
            return self.read_line(cancel);
        }
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                let _stdin_guard = stdin_lock.lock();
                read_secret_line_crossterm(c)
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg),
                ) => Err(msg),
                Err(BlockingError::Failed(msg)) => Err(msg),
            }
        })
    }

    fn read_approval_key(&self, cancel: CancelToken) -> BoxFuture<Result<Option<char>, String>> {
        if !self.is_tty() {
            return Box::pin(async {
                Err("interactive approval unavailable on non-TTY stdin (use --permission-mode bypass or --dangerously-skip-permissions)".to_string())
            });
        }
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                let _stdin_guard = stdin_lock.lock();
                read_single_approval_key_crossterm(c)
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg),
                ) => Err(msg),
                Err(BlockingError::Failed(msg)) => Err(msg),
            }
        })
    }

    fn select_menu(
        &self,
        title: &str,
        items: &[String],
        cancel: CancelToken,
    ) -> BoxFuture<Result<Option<usize>, String>> {
        if !self.is_tty() {
            return Box::pin(async { Ok(None) });
        }
        let title = title.to_string();
        let items = items.to_vec();
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                let _stdin_guard = stdin_lock.lock();
                select_menu_crossterm(&title, &items, c)
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg),
                ) => Err(msg),
                Err(BlockingError::Failed(msg)) => Err(msg),
            }
        })
    }

    fn inspect_folds(
        &self,
        title: &str,
        entries: Vec<FoldInspectEntry>,
        cancel: CancelToken,
    ) -> BoxFuture<Result<(), String>> {
        if !self.is_tty() {
            return Box::pin(async { Ok(()) });
        }
        let title = title.to_string();
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                let _stdin_guard = stdin_lock.lock();
                inspect_folds_crossterm(&title, &entries, c)
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg),
                ) => Err(msg),
                Err(BlockingError::Failed(msg)) => Err(msg),
            }
        })
    }

    fn prompt_active(&self) -> bool {
        self.interrupt_paused.load(Ordering::Acquire) || crate::editor::steer_prompt_active()
    }

    fn set_interrupt_watch_paused(&self, paused: bool) {
        self.interrupt_paused.store(paused, Ordering::Release);
        let _guard = self.watcher_in_raw.0.lock();
        self.watcher_in_raw.1.notify_all();
    }

    fn wait_interrupt_watch_not_in_raw(&self) {
        let mut guard = self.watcher_in_raw.0.lock();
        while *guard {
            guard = self.watcher_in_raw.1.wait(guard);
        }
    }

    fn take_pending_steer_draft(&self) -> Option<String> {
        self.pending_steer_draft.lock().take()
    }

    fn set_prompt_prefill(&self, draft: Option<String>) {
        *self.prompt_prefill.lock() = draft.filter(|s| !s.is_empty());
    }

    fn watch_interrupt(&self, cancel: CancelToken, stop: Arc<AtomicBool>) -> BoxFuture<()> {
        let paused = Arc::clone(&self.interrupt_paused);
        let watcher_in_raw = Arc::clone(&self.watcher_in_raw);
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            let _ = run_blocking_io(CancelToken::new(), move |_| {
                watch_interrupt_crossterm(&cancel, &stop, &paused, &watcher_in_raw, &stdin_lock);
            })
            .await;
        })
    }

    fn watch_live_control(
        &self,
        cancel: CancelToken,
        stop: Arc<AtomicBool>,
        steer_tx: tokio::sync::mpsc::UnboundedSender<String>,
    ) -> BoxFuture<()> {
        let paused = Arc::clone(&self.interrupt_paused);
        let watcher_in_raw = Arc::clone(&self.watcher_in_raw);
        let stdin_lock = Arc::clone(&self.stdin_lock);
        let pending_draft = Arc::clone(&self.pending_steer_draft);
        Box::pin(async move {
            let _ = run_blocking_io(CancelToken::new(), move |_| {
                watch_interrupt_or_steer_crossterm(
                    &cancel,
                    &LiveControlSync {
                        stop: &stop,
                        paused: &paused,
                        watcher_in_raw: &watcher_in_raw,
                        stdin_lock: &stdin_lock,
                        steer_tx: Some(&steer_tx),
                        pending_draft: Some(&pending_draft),
                    },
                );
            })
            .await;
        })
    }
}

pub fn format_approval_preview(tool_name: &str, args: &serde_json::Value) -> Option<String> {
    fn preview_line(prefix: &str, line: &str) -> String {
        let clean = sanitize_terminal_text(line);
        if clean.chars().count() <= 120 {
            format!("    {prefix} {clean}")
        } else {
            let head: String = clean.chars().take(117).collect();
            format!("    {prefix} {head}...")
        }
    }

    let mut out = Vec::new();
    match tool_name {
        "edit_file" => {
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                out.push(format!("  [diff] {}", sanitize_terminal_text(path)));
            }
            if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
                for edit in edits.iter().take(3) {
                    if let Some(old) = edit.get("old_text").and_then(|v| v.as_str()) {
                        for line in old.lines().take(4) {
                            out.push(preview_line("-", line));
                        }
                    }
                    if let Some(new_t) = edit.get("new_text").and_then(|v| v.as_str()) {
                        for line in new_t.lines().take(4) {
                            out.push(preview_line("+", line));
                        }
                    }
                }
            } else {
                if let Some(old) = args.get("old_text").and_then(|v| v.as_str()) {
                    for line in old.lines().take(6) {
                        out.push(preview_line("-", line));
                    }
                }
                if let Some(new_t) = args.get("new_text").and_then(|v| v.as_str()) {
                    for line in new_t.lines().take(6) {
                        out.push(preview_line("+", line));
                    }
                }
            }
        }
        "write_file" => {
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                out.push(format!("  [write] {}", sanitize_terminal_text(path)));
            }
            if let Some(content) = args.get("content").and_then(|v| v.as_str()) {
                let total = content.lines().count();
                for line in content.lines().take(10) {
                    out.push(preview_line("+", line));
                }
                if total > 10 {
                    out.push(format!("    ... (+{} more lines)", total - 10));
                }
            }
        }
        "delete_file" => {
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                out.push(format!("  [delete] - {}", sanitize_terminal_text(path)));
            }
        }
        "shell" => {
            if let Some(hash) = args.get("compare_commit") {
                out.push(format!(
                    "  [runs twice] disposable Git checkout {} then live workspace",
                    sanitize_terminal_text(&hash.to_string())
                ));
            }
            if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
                if let Some(argv) = args.get("argv") {
                    out.push(format!(
                        "  [direct] {} {}",
                        sanitize_terminal_text(&serde_json::json!(cmd).to_string()),
                        sanitize_terminal_text(&argv.to_string())
                    ));
                } else {
                    out.push(preview_line("$", cmd));
                }
            }
        }
        _ => {}
    }
    (!out.is_empty()).then(|| out.join("\n"))
}

/// Returns `true` only for low-risk tools where a blanket session-wide allow rule (without
/// command prefix or path scoping) is safe to offer interactively.
///
/// High-risk tools (`shell`, `proc_start`, `delete_file`, destructive tools, and open-world tools)
/// NEVER offer blanket `a=session`; users approve once (`y`) or adopt a least-privilege scoped
/// rule (`p`, e.g. command prefix / workspace path glob / MCP domain).
fn allows_blanket_session_tool_grant(
    tool_name: &str,
    annotations: &elfin_ir::ToolAnnotations,
) -> bool {
    !matches!(tool_name, "shell" | "proc_start" | "delete_file")
        && !annotations.destructive
        && !annotations.open_world
}

/// Stateless terminal adapter for `approval@1`. The CLI asks its access
/// controller to commit a mode switch before approving the current call.
/// Standalone hosts receive `ApproveAndSwitchMode` for `permission@1` to apply.
/// Session rules and audit records remain owned by `permission@1`.
pub struct TerminalApprovalProvider {
    io: Arc<dyn TerminalIo>,
    json_mode: bool,
    escalation_applier: std::sync::OnceLock<SandboxEscalationApplier>,
    access_gate: std::sync::OnceLock<Arc<crate::access::AccessGate>>,
}

impl TerminalApprovalProvider {
    pub fn new(io: Arc<dyn TerminalIo>) -> Self {
        Self::new_with_json(io, false)
    }

    pub fn new_with_json(io: Arc<dyn TerminalIo>, json_mode: bool) -> Self {
        Self {
            io,
            json_mode,
            escalation_applier: std::sync::OnceLock::new(),
            access_gate: std::sync::OnceLock::new(),
        }
    }

    pub(crate) fn attach_access_controller(&self, ctrl: &Arc<crate::access::AccessController>) {
        let _ = self.access_gate.set(ctrl.gate.clone());
        self.attach_escalation_applier(ctrl.escalation_applier());
    }

    /// Attach a host-owned escalation applier enabling interactive one-shot unconfined retry,
    /// directory grants, and live session Full Access promotion when a tool hits a sandbox block.
    pub fn attach_escalation_applier(&self, applier: SandboxEscalationApplier) {
        let _ = self.escalation_applier.set(applier);
    }

    /// Builder-style variant for tests and direct assembly.
    pub fn with_escalation_applier(self, applier: Option<SandboxEscalationApplier>) -> Self {
        if let Some(a) = applier {
            self.attach_escalation_applier(a);
        }
        self
    }
}

impl ApprovalProvider for TerminalApprovalProvider {
    fn approve(
        &self,
        req: ApprovalRequest,
        cancel: CancelToken,
    ) -> BoxFuture<Result<ApprovalDecision, corin::core::ErrorPayload>> {
        let io = Arc::clone(&self.io);
        let json_mode = self.json_mode;
        let escalation_applier = self.escalation_applier.get().cloned();
        let access_gate = self.access_gate.get().cloned();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(approval_cancelled_error("approval prompt cancelled"));
            }
            if json_mode {
                return Ok(ApprovalDecision::Deny {
                    reason: "interactive approval unavailable in --json mode (use --permission-mode bypass or --dangerously-skip-permissions)".to_string(),
                });
            }
            if let Some(esc) = req.sandbox_escalation.as_ref() {
                let Some(applier) = escalation_applier else {
                    return Ok(ApprovalDecision::Deny {
                        reason: "sandbox escalation unavailable in this host".to_string(),
                    });
                };
                let _pause = InterruptWatchPauseGuard::pause(Arc::clone(&io), cancel.clone()).await;
                if cancel.is_cancelled() {
                    return Err(approval_cancelled_error("approval prompt cancelled"));
                }
                let clean_summary = sanitize_terminal_text(&esc.summary);
                let clean_name = sanitize_terminal_text(&req.tool_name);
                io.write_out(&format!("\n  [sandbox blocked] {clean_summary}"));
                let confirm_replay = matches!(req.tool_name.as_str(), "shell" | "proc_start")
                    || (!req.read_only && !req.annotations.idempotent);
                if confirm_replay {
                    let args = elfin_ir::redact_secrets_in_text(&req.arguments.to_string());
                    io.write_out(&format!("\n  [retry arguments] {}\n  The first attempt may have changed state. Check its effects before repeating the entire operation.", sanitize_terminal_text(&args)));
                }
                let mut choices = vec!["y=retry once unconfined".to_string()];
                if let Some(dir) = esc.target_path.as_deref() {
                    let clean_dir = sanitize_terminal_text(dir);
                    let access_word = if esc.needs_write { "write" } else { "read" };
                    choices.push(format!("w=allow `{clean_dir}` ({access_word})"));
                }
                choices.push("f=full-access for session".to_string());
                choices.push("n=deny".to_string());
                io.write_out(&format!(
                    "\n  [retry? (sandbox)] tool=`{clean_name}` [{}]: ",
                    choices.join(" / ")
                ));
                io.flush();
                let picked =
                    match io.read_approval_key(cancel.clone()).await {
                        Ok(Some(ch)) => match ch.to_ascii_lowercase() {
                            'y' => Some(SandboxEscalationChoice::RetryOnceUnconfined {
                                session_id: req.session_id.clone(),
                                run_id: req.run_id.clone(),
                                tool_call_id: req.tool_call_id.clone(),
                                tool_name: req.tool_name.clone(),
                            }),
                            'w' if esc.target_path.is_some() => esc.target_path.as_ref().map(|p| {
                                SandboxEscalationChoice::GrantDir {
                                    dir: std::path::PathBuf::from(p),
                                    writable: esc.needs_write,
                                }
                            }),
                            'f' => Some(SandboxEscalationChoice::SwitchSessionFullAccess),
                            _ => None,
                        },
                        Ok(None) => None,
                        Err(msg) => {
                            if cancel.is_cancelled() {
                                return Err(approval_cancelled_error(msg));
                            }
                            return Ok(ApprovalDecision::Deny {
                                reason: format!("stdin read failed (fail-closed): {msg}"),
                            });
                        }
                    };
                let Some(choice) = picked else {
                    return Ok(ApprovalDecision::Deny {
                        reason: "sandbox escalation declined by user".to_string(),
                    });
                };
                if confirm_replay {
                    io.write_out("\n  Repeat the entire operation with this access? [y/N] ");
                    io.flush();
                    let answer = io.read_approval_key(cancel.clone()).await;
                    if cancel.is_cancelled() {
                        return Err(approval_cancelled_error("approval prompt cancelled"));
                    }
                    if !matches!(answer, Ok(Some('y' | 'Y'))) {
                        return Ok(ApprovalDecision::Deny {
                            reason: "sandbox replay not confirmed".to_string(),
                        });
                    }
                }
                let result = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(approval_cancelled_error("approval prompt cancelled")),
                    result = applier(choice) => result,
                };
                return match result {
                    Ok(_) => Ok(ApprovalDecision::Approve),
                    Err(err) => {
                        if access_gate
                            .as_ref()
                            .is_none_or(|gate| gate.should_report(&err))
                        {
                            io.write_err_sanitized(&format!(
                                "  [sandbox escalation error] {err}\n"
                            ));
                            io.flush();
                        }
                        Ok(ApprovalDecision::Deny { reason: err })
                    }
                };
            }
            let _pause = InterruptWatchPauseGuard::pause(Arc::clone(&io), cancel.clone()).await;
            if cancel.is_cancelled() {
                return Err(approval_cancelled_error("approval prompt cancelled"));
            }
            if let Some(preview) = format_approval_preview(&req.tool_name, &req.arguments) {
                io.write_out(&format!("\n{preview}"));
            }
            if let Some(reason) = req.risk_reason.as_deref().filter(|s| !s.trim().is_empty()) {
                let clean_reason = sanitize_terminal_text(reason);
                io.write_out(&format!("\n  [reason] {clean_reason}"));
            }
            let clean_name = sanitize_terminal_text(&req.tool_name);
            let clean_args = sanitize_terminal_text(&req.arguments.to_string());
            let primary_suggestion = req.suggested_rules.first().cloned();
            let allow_blanket_session =
                allows_blanket_session_tool_grant(&req.tool_name, &req.annotations);
            let mut choices = vec!["y=once".to_string()];
            if let Some(rule) = primary_suggestion.as_ref() {
                let scope_label = format_suggested_rule_label(rule);
                choices.push(format!("p=allow {scope_label}"));
            }
            if allow_blanket_session {
                choices.push("a=session".to_string());
            }
            let can_switch_auto = req
                .switchable_modes
                .contains(&elfin_ir::PermissionMode::Auto);
            let can_switch_edits = req
                .switchable_modes
                .contains(&elfin_ir::PermissionMode::AcceptEdits);
            let can_switch_bypass = req
                .switchable_modes
                .contains(&elfin_ir::PermissionMode::BypassPermissions);
            if can_switch_auto {
                choices.push("m=auto".to_string());
            }
            if can_switch_edits {
                choices.push("e=accept-edits".to_string());
            }
            if can_switch_bypass {
                choices.push("b=bypass".to_string());
            }
            choices.push("n=deny".to_string());
            let prompt_choices = format!("[{}]", choices.join(" / "));
            let mode_tag = req
                .current_mode
                .map(|m| format!(" (mode={})", m.label()))
                .unwrap_or_default();
            io.write_out(&format!(
                "\n  [approve?{mode_tag}] tool=`{clean_name}` args={clean_args} {prompt_choices}: "
            ));
            io.flush();
            match io.read_approval_key(cancel.clone()).await {
                Ok(Some(ch)) => match ch.to_ascii_lowercase() {
                    'p' => {
                        if let Some(rule) = primary_suggestion {
                            Ok(ApprovalDecision::ApproveWithRule(rule))
                        } else {
                            Ok(ApprovalDecision::Approve)
                        }
                    }
                    'a' if allow_blanket_session => Ok(ApprovalDecision::ApproveWithRule(
                        elfin_ir::PermissionRule {
                            id: format!("session.tool.{}", req.tool_name),
                            effect: elfin_ir::PermissionRuleEffect::Allow,
                            scope: elfin_ir::PermissionScope::Session,
                            tool_pattern: req.tool_name,
                            path_glob: None,
                            command_prefix: None,
                            source_pattern: None,
                            domain_glob: None,
                            reason: Some("approved for session in CLI prompt".to_string()),
                        },
                    )),
                    key @ ('m' | 'e' | 'b')
                        if (key == 'm' && can_switch_auto)
                            || (key == 'e' && can_switch_edits)
                            || (key == 'b' && can_switch_bypass) =>
                    {
                        let mode = match key {
                            'm' => elfin_ir::PermissionMode::Auto,
                            'e' => elfin_ir::PermissionMode::AcceptEdits,
                            _ => elfin_ir::PermissionMode::BypassPermissions,
                        };
                        if let Some(apply) = escalation_applier {
                            if cancel.is_cancelled() {
                                return Err(approval_cancelled_error("approval prompt cancelled"));
                            }
                            // Do not ask permission@1 to apply the change a second time.
                            let result = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return Err(approval_cancelled_error("approval prompt cancelled")),
                                result = apply(SandboxEscalationChoice::SwitchPermissionMode(mode)) => result,
                            };
                            match result {
                                Ok(_) => Ok(ApprovalDecision::Approve),
                                Err(reason) => Ok(ApprovalDecision::Deny { reason }),
                            }
                        } else {
                            Ok(ApprovalDecision::ApproveAndSwitchMode(mode))
                        }
                    }
                    'y' => Ok(ApprovalDecision::Approve),
                    _ => Ok(ApprovalDecision::Deny {
                        reason: "denied by user in CLI prompt".to_string(),
                    }),
                },
                Ok(None) => Ok(ApprovalDecision::Deny {
                    reason: "stdin EOF during approval prompt (fail-closed)".to_string(),
                }),
                Err(msg) => {
                    if cancel.is_cancelled() {
                        Err(approval_cancelled_error(msg))
                    } else {
                        Ok(ApprovalDecision::Deny {
                            reason: format!("stdin read failed (fail-closed): {msg}"),
                        })
                    }
                }
            }
        })
    }
}

fn format_suggested_rule_label(rule: &elfin_ir::PermissionRule) -> String {
    if let Some(prefix) = rule.command_prefix.as_deref() {
        return format!("`{}`*", sanitize_terminal_text(prefix));
    }
    if let Some(glob) = rule.path_glob.as_deref() {
        return format!("`{}`", sanitize_terminal_text(glob));
    }
    if let Some(src) = rule.source_pattern.as_deref() {
        return format!("`{}`", sanitize_terminal_text(src));
    }
    format!("`{}`", sanitize_terminal_text(&rule.tool_pattern))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn format_approval_preview_renders_bounded_diff_write_delete_and_shell() {
        let edit_preview = format_approval_preview(
            "edit_file",
            &json!({ "path": "src/lib.rs", "old_text": "before", "new_text": "after" }),
        )
        .expect("edit preview");
        assert!(edit_preview.contains("[diff] src/lib.rs"), "{edit_preview}");
        assert!(edit_preview.contains("- before"), "{edit_preview}");
        assert!(edit_preview.contains("+ after"), "{edit_preview}");

        let write_preview = format_approval_preview(
            "write_file",
            &json!({ "path": "a.txt", "content": "l1\nl2" }),
        )
        .expect("write preview");
        assert!(write_preview.contains("[write] a.txt"), "{write_preview}");
        assert!(write_preview.contains("+ l1"), "{write_preview}");

        let del_preview = format_approval_preview("delete_file", &json!({ "path": "tmp.txt" }))
            .expect("delete preview");
        assert!(del_preview.contains("[delete] - tmp.txt"), "{del_preview}");

        let sh_preview = format_approval_preview("shell", &json!({ "command": "cargo test" }))
            .expect("shell preview");
        assert!(sh_preview.contains("$ cargo test"), "{sh_preview}");
        let compare = format_approval_preview(
            "shell",
            &json!({
                 "command":"python","argv":["-"],"compare_commit":"a".repeat(40)
            }),
        )
        .unwrap();
        assert!(
            compare.contains("runs twice")
                && compare.contains("live workspace")
                && compare.contains("[direct]")
        );
    }

    #[test]
    fn format_suggested_rule_label_formats_prefix_glob_and_source() {
        let prefix_rule = elfin_ir::PermissionRule {
            id: "r1".to_string(),
            effect: elfin_ir::PermissionRuleEffect::Allow,
            scope: elfin_ir::PermissionScope::Session,
            tool_pattern: "shell".to_string(),
            path_glob: None,
            command_prefix: Some("cargo test".to_string()),
            source_pattern: None,
            domain_glob: None,
            reason: None,
        };
        assert_eq!(format_suggested_rule_label(&prefix_rule), "`cargo test`*");

        let glob_rule = elfin_ir::PermissionRule {
            id: "r2".to_string(),
            effect: elfin_ir::PermissionRuleEffect::Allow,
            scope: elfin_ir::PermissionScope::Session,
            tool_pattern: "edit_file".to_string(),
            path_glob: Some("crates/tools/*".to_string()),
            command_prefix: None,
            source_pattern: None,
            domain_glob: None,
            reason: None,
        };
        assert_eq!(format_suggested_rule_label(&glob_rule), "`crates/tools/*`");
    }

    #[tokio::test]
    async fn terminal_approval_a_session_and_b_bypass_return_typed_decisions_without_local_state() {
        struct KeyIo {
            key: char,
            out: Mutex<String>,
        }
        impl TerminalIo for KeyIo {
            fn is_tty(&self) -> bool {
                false
            }
            fn write_out(&self, text: &str) {
                self.out.lock().push_str(text);
            }
            fn write_err(&self, _text: &str) {}
            fn flush(&self) {}
            fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
                Box::pin(async { Ok(None) })
            }
            fn read_approval_key(
                &self,
                _cancel: CancelToken,
            ) -> BoxFuture<Result<Option<char>, String>> {
                let k = self.key;
                Box::pin(async move { Ok(Some(k)) })
            }
        }

        let mk_shell_ctx = || ApprovalRequest {
            session_id: "s1".to_string(),
            run_id: "r1".to_string(),
            turn: 1,
            tool_call_id: "tc1".to_string(),
            tool_name: "shell".to_string(),
            arguments: json!({ "command": "git push" }),
            read_only: false,
            parallel_safe: false,
            annotations: elfin_ir::ToolAnnotations {
                destructive: true,
                open_world: true,
                source: Some("builtin".to_string()),
                ..Default::default()
            },
            consecutive_identical_calls: 0,
            suggested_rules: vec![elfin_ir::PermissionRule {
                id: "suggest.shell.prefix.gitpush".to_string(),
                effect: elfin_ir::PermissionRuleEffect::Allow,
                scope: elfin_ir::PermissionScope::Session,
                tool_pattern: "shell".to_string(),
                path_glob: None,
                command_prefix: Some("git push".to_string()),
                source_pattern: None,
                domain_glob: None,
                reason: Some("allow git push prefix".to_string()),
            }],
            current_mode: Some(elfin_ir::PermissionMode::Auto),
            risk_reason: Some("[auto-classifier:high] pushes to remote".to_string()),
            switchable_modes: vec![
                elfin_ir::PermissionMode::AcceptEdits,
                elfin_ir::PermissionMode::BypassPermissions,
            ],
            sandbox_escalation: None,
        };

        // 1. High-risk `shell` NEVER offers blanket `a=session`; pressing `a` fails closed as Deny.
        let io_a = Arc::new(KeyIo {
            key: 'a',
            out: Mutex::new(String::new()),
        });
        let provider_a = TerminalApprovalProvider::new(Arc::clone(&io_a) as Arc<dyn TerminalIo>);
        let dec_a = provider_a
            .approve(mk_shell_ctx(), CancelToken::new())
            .await
            .expect("approve a");
        assert!(
            matches!(dec_a, ApprovalDecision::Deny { .. }),
            "high-risk shell must fail closed on blanket 'a' keypress, got {dec_a:?}"
        );
        let rendered = io_a.out.lock().clone();
        assert!(
            !rendered.contains("a=session"),
            "high-risk shell prompt must omit a=session: {rendered}"
        );
        assert!(
            rendered.contains("p=allow `git push`*"),
            "prompt must offer least-privilege prefix option: {rendered}"
        );
        assert!(
            rendered.contains("[reason] [auto-classifier:high] pushes to remote"),
            "{rendered}"
        );
        assert!(rendered.contains("b=bypass"), "{rendered}");

        // 2. Pressing `p` adopts the least-privilege scoped PermissionRule.
        let io_p = Arc::new(KeyIo {
            key: 'p',
            out: Mutex::new(String::new()),
        });
        let provider_p = TerminalApprovalProvider::new(Arc::clone(&io_p) as Arc<dyn TerminalIo>);
        let dec_p = provider_p
            .approve(mk_shell_ctx(), CancelToken::new())
            .await
            .expect("approve p");
        match dec_p {
            ApprovalDecision::ApproveWithRule(rule) => {
                assert_eq!(rule.id, "suggest.shell.prefix.gitpush");
                assert_eq!(rule.command_prefix.as_deref(), Some("git push"));
            }
            other => panic!("expected scoped ApproveWithRule, got {other:?}"),
        }

        // 3. Low-risk non-destructive, non-open-world tool still supports `a=session`.
        let mut low_risk_ctx = mk_shell_ctx();
        low_risk_ctx.tool_name = "format_doc".to_string();
        low_risk_ctx.annotations = elfin_ir::ToolAnnotations {
            destructive: false,
            open_world: false,
            source: Some("builtin".to_string()),
            ..Default::default()
        };
        low_risk_ctx.suggested_rules.clear();
        let io_low = Arc::new(KeyIo {
            key: 'a',
            out: Mutex::new(String::new()),
        });
        let provider_low =
            TerminalApprovalProvider::new(Arc::clone(&io_low) as Arc<dyn TerminalIo>);
        let dec_low = provider_low
            .approve(low_risk_ctx, CancelToken::new())
            .await
            .expect("approve low risk a");
        match dec_low {
            ApprovalDecision::ApproveWithRule(rule) => {
                assert_eq!(rule.id, "session.tool.format_doc");
                assert_eq!(rule.tool_pattern, "format_doc");
            }
            other => panic!("expected ApproveWithRule for low-risk tool, got {other:?}"),
        }

        // 4. Pressing `b` emits ApproveAndSwitchMode(BypassPermissions).
        let io_b = Arc::new(KeyIo {
            key: 'b',
            out: Mutex::new(String::new()),
        });
        let provider_b = TerminalApprovalProvider::new(Arc::clone(&io_b) as Arc<dyn TerminalIo>);
        let dec_b = provider_b
            .approve(mk_shell_ctx(), CancelToken::new())
            .await
            .expect("approve b");
        assert_eq!(
            dec_b,
            ApprovalDecision::ApproveAndSwitchMode(elfin_ir::PermissionMode::BypassPermissions)
        );
    }
}
