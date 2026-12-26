use crate::access::{SandboxEscalationApplier, SandboxEscalationChoice};
mod review;
use crate::editor::{
    clear_active_live_region_externally, display_width, flush_coordinated, inspect_folds_crossterm,
    merge_pending_steer_draft, read_prompt_crossterm_with_live_files, read_secret_line_crossterm,
    read_single_approval_key_crossterm, select_menu_crossterm, watch_interrupt_crossterm,
    watch_interrupt_or_steer_crossterm, write_stderr_coordinated, write_stdout_coordinated,
    FoldInspectEntry, LiveControlSync, LiveSteerState, PromptOutcome, PromptReadParams,
};
use crate::markdown::sanitize_terminal_text;
use corin::core::sync::{Condvar, Mutex};
use corin::core::{run_blocking_io, BlockingError};
use corin::core::{BoxFuture, CancelToken};
use elfin_contracts::{approval_cancelled_error, ApprovalDecision, ApprovalProvider};
use elfin_ir::ApprovalRequest;
use elfin_permission::routing::allows_blanket_session_tool_grant;
pub(crate) use review::display_args as redact_args_for_display;
use review::{cancel_turn, clean, heading};
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub trait TerminalIo: Send + Sync {
    fn set_workspace_file_index(&self, _index: Option<crate::editor::WorkspaceFileIndex>) {}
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

    fn select_session(
        &self,
        browser: crate::session_ux::SessionBrowser,
        cancel: CancelToken,
    ) -> BoxFuture<Result<Option<crate::session_ux::SessionSelection>, String>> {
        let mut labels: Vec<_> = browser.items.iter().map(|e| e.fallback.clone()).collect();
        labels.push("+ Start new session".into());
        let selection = self.select_menu(
            "Sessions (newest first, ↑/↓ + Enter, Esc to cancel)",
            &labels,
            cancel,
        );
        Box::pin(async move {
            selection
                .await
                .map(|opt| opt.map(crate::session_ux::SessionSelection::Open))
        })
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

    /// Persist an unapplied steer message/draft for automatic pre-fill into the next idle prompt.
    fn save_pending_steer_draft(&self, _draft: String) {}

    fn take_prompt_prefill(&self) -> Option<String> {
        None
    }
    fn set_prompt_prefill(&self, _draft: Option<String>) {}

    /// Shared docked live steer composer state (available on interactive TTY terminals).
    fn live_steer(&self) -> Option<Arc<LiveSteerState>> {
        None
    }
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
            clear_active_live_region_externally();
        })
        .await;
        guard
    }
}

impl Drop for InterruptWatchPauseGuard {
    fn drop(&mut self) {
        self.io.set_interrupt_watch_paused(false);
        if let Some(live) = self.io.live_steer() {
            live.trigger_repaint();
        }
    }
}

#[derive(Debug, Default)]
pub struct StdTerminalIo {
    workspace_file_index: Mutex<Option<crate::editor::WorkspaceFileIndex>>,
    interrupt_paused: Arc<AtomicBool>,
    watcher_in_raw: Arc<(Mutex<bool>, Condvar)>,
    stdin_lock: Arc<Mutex<()>>,
    pending_steer_draft: Arc<Mutex<Option<String>>>,
    prompt_prefill: Arc<Mutex<Option<String>>>,
    live_steer: Arc<LiveSteerState>,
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
    fn set_workspace_file_index(&self, index: Option<crate::editor::WorkspaceFileIndex>) {
        *self.workspace_file_index.lock() = index;
    }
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
        let live_files = self.workspace_file_index.lock().clone();
        let files = if live_files.is_some() {
            Vec::new()
        } else {
            workspace_files.to_vec()
        };
        let dropped = self.live_steer.take_draft_warning();
        if dropped > 0 {
            self.write_out(&format!(
                "[steer draft truncated (-{dropped} B); review before pressing Enter]\n"
            ));
        }
        let initial_draft = self.prompt_prefill.lock().take();
        let prompt_prefill = Arc::clone(&self.prompt_prefill);
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                let _stdin_guard = stdin_lock.lock();
                read_prompt_crossterm_with_live_files(
                    &PromptReadParams {
                        prompt_prefix: &prefix,
                        prompt_cols,
                        mode_hint: &hint,
                        history: &hist,
                        slash_cmds: &cmds,
                        workspace_files: &files,
                        initial_draft: initial_draft.as_deref(),
                    },
                    live_files,
                    c,
                )
            })
            .await
            {
                Ok(Ok((outcome, preserved_draft))) => {
                    if let Some(draft) = preserved_draft {
                        *prompt_prefill.lock() = Some(draft);
                    }
                    Ok(outcome)
                }
                Ok(Err(err)) => Err(err),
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
                Err("interactive approval unavailable on non-TTY stdin; request denied".to_string())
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

    fn select_session(
        &self,
        browser: crate::session_ux::SessionBrowser,
        cancel: CancelToken,
    ) -> BoxFuture<Result<Option<crate::session_ux::SessionSelection>, String>> {
        if !self.is_tty() {
            return Box::pin(async { Ok(None) });
        }
        let stdin_lock = Arc::clone(&self.stdin_lock);
        Box::pin(async move {
            match run_blocking_io(cancel, move |token| {
                let _stdin_guard = stdin_lock.lock();
                crate::editor::choose_session(&browser, token)
            })
            .await
            {
                Ok(res) => res,
                Err(
                    BlockingError::CancelledBeforeStart(msg)
                    | BlockingError::CancelledInFlight(msg)
                    | BlockingError::Failed(msg),
                ) => Err(msg),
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

    fn save_pending_steer_draft(&self, draft: String) {
        merge_pending_steer_draft(&self.pending_steer_draft, draft);
    }

    fn take_prompt_prefill(&self) -> Option<String> {
        self.prompt_prefill.lock().take()
    }
    fn set_prompt_prefill(&self, draft: Option<String>) {
        *self.prompt_prefill.lock() = draft.filter(|s| !s.is_empty());
    }

    fn live_steer(&self) -> Option<Arc<LiveSteerState>> {
        self.is_tty().then(|| Arc::clone(&self.live_steer))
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
        let live_steer = Arc::clone(&self.live_steer);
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
                        live_steer: Some(&live_steer),
                    },
                );
            })
            .await;
        })
    }
}

mod approval_preview;
pub use approval_preview::format_approval_preview;

/// Stateless terminal adapter for `approval@1`. The CLI asks its access
/// controller to commit a mode switch before approving the current call.
/// Standalone hosts receive `ApproveAndSwitchMode` for `permission@1` to apply.
/// Session rules and audit records remain owned by `permission@1`.
pub struct TerminalApprovalProvider {
    prompt: Arc<tokio::sync::Semaphore>,
    workspace: Option<String>,
    explicit_approval: bool,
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
            prompt: Arc::new(tokio::sync::Semaphore::new(1)),
            workspace: None,
            explicit_approval: false,
            escalation_applier: std::sync::OnceLock::new(),
            access_gate: std::sync::OnceLock::new(),
        }
    }

    pub(crate) fn with_review_context(mut self, workspace: Option<String>, explicit: bool) -> Self {
        self.workspace = workspace;
        self.explicit_approval = explicit;
        self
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
        let prompt = Arc::clone(&self.prompt);
        let workspace = self.workspace.clone();
        let explicit = self.explicit_approval;
        // The interactive host owns mode changes through /permissions. A tool approval
        // should not mutate the access profile in the middle of the same evaluation.
        let scoped_prompt = explicit || workspace.is_some();
        let escalation_applier = self.escalation_applier.get().cloned();
        let access_gate = self.access_gate.get().cloned();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(approval_cancelled_error("approval prompt cancelled"));
            }
            if json_mode {
                return Ok(ApprovalDecision::Deny {
                    reason: "interactive approval unavailable in --json mode; request denied"
                        .to_string(),
                });
            }
            let _permit = tokio::select! {
                biased;
                _=cancel.cancelled()=>return Err(approval_cancelled_error("approval queue cancelled")),
                permit=prompt.acquire()=>permit.map_err(|_|approval_cancelled_error("approval queue closed"))?,
            };
            let meta =
                approval_preview::ApprovalPreviewMeta::from_raw(&req.tool_name, &req.arguments);
            let args = redact_args_for_display(&req.arguments);
            let context = heading(&req, workspace.as_deref());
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
                io.write_out(&context);
                let clean_summary = clean(&esc.summary);
                let clean_name = sanitize_terminal_text(&req.tool_name);
                io.write_out(&format!("\n  [sandbox blocked] {clean_summary}"));
                let warn_replay = matches!(req.tool_name.as_str(), "shell" | "proc_start")
                    || (!req.read_only && !req.annotations.idempotent);
                if warn_replay {
                    let args = args.to_string();
                    io.write_out(&format!("\n  [retry arguments] {}\n  The first attempt may have changed state. Check its effects first. Choosing access below also repeats the entire operation once.", sanitize_terminal_text(&args)));
                }
                let mut choices = vec!["y=repeat once outside sandbox".to_string()];
                if let Some(dir) = esc.target_path.as_deref() {
                    let clean_dir = clean(dir);
                    let access_word = if esc.needs_write { "write" } else { "read" };
                    choices.push(format!(
                        "w=allow `{clean_dir}` ({access_word}) for this session and retry"
                    ));
                }
                if !scoped_prompt {
                    choices.push("f=full-access for session and retry".to_string());
                }
                choices.push("c=cancel run".to_string());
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
                            'c' | '\x03' => return Err(cancel_turn()),
                            'f' if !scoped_prompt => {
                                Some(SandboxEscalationChoice::SwitchSessionFullAccess)
                            }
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
                if cancel.is_cancelled() {
                    return Err(approval_cancelled_error("approval prompt cancelled"));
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
            io.write_out(&context);
            let clean_name = sanitize_terminal_text(&req.tool_name);
            let preview =
                approval_preview::format_approval_preview_with_meta(&req.tool_name, &args, meta);
            let has_preview = preview.is_some();
            if let Some(preview) = preview {
                io.write_out(&format!("\n{preview}"));
            }
            if let Some(reason) = req.risk_reason.as_deref().filter(|s| !s.trim().is_empty()) {
                let clean_reason = clean(reason);
                io.write_out(&format!("\n  [reason] {clean_reason}"));
            }
            let args_suffix = if has_preview {
                String::new()
            } else {
                let redacted = elfin_ir::redact_secrets_in_text(&args.to_string());
                let clean_args = sanitize_terminal_text(&redacted);
                let short = if clean_args.chars().count() > 240 {
                    let prefix: String = clean_args.chars().take(239).collect();
                    format!("{prefix}…")
                } else {
                    clean_args
                };
                format!(" args={short}")
            };
            let primary_suggestion = req.suggested_rules.first().cloned();
            let allow_blanket_session = !scoped_prompt
                && allows_blanket_session_tool_grant(&req.tool_name, &req.annotations);
            let mut choices = vec!["y=once".to_string()];
            if let Some(rule) = primary_suggestion.as_ref() {
                let scope_label = clean(&format_suggested_rule_label(rule));
                choices.push(format!("p=allow {scope_label} for this session"));
            }
            if allow_blanket_session {
                choices.push("a=session".to_string());
            }
            let can_switch_auto = !scoped_prompt
                && req
                    .switchable_modes
                    .contains(&elfin_ir::PermissionMode::Auto);
            let can_switch_edits = !scoped_prompt
                && req
                    .switchable_modes
                    .contains(&elfin_ir::PermissionMode::AcceptEdits);
            let can_switch_bypass = !scoped_prompt
                && req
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
            choices.push("n=deny action".to_string());
            choices.push("c=cancel run".to_string());
            let prompt_choices = format!("[{}]", choices.join(" / "));
            let mode_tag = req
                .current_mode
                .map(|m| format!(" (mode={})", m.label()))
                .unwrap_or_default();
            io.write_out(&format!(
                "\n  [approve?{mode_tag}] tool=`{clean_name}`{args_suffix} {prompt_choices}: "
            ));
            io.flush();
            let answer = io.read_approval_key(cancel.clone()).await;
            if cancel.is_cancelled() {
                return Err(approval_cancelled_error("approval prompt cancelled"));
            }
            match answer {
                Ok(Some(ch)) => match ch.to_ascii_lowercase() {
                    'c' | '\x03' => Err(cancel_turn()),
                    'p' => {
                        if let Some(rule) = primary_suggestion {
                            Ok(ApprovalDecision::ApproveWithRule(rule))
                        } else {
                            Ok(ApprovalDecision::Deny {
                                reason: "no session rule offered".into(),
                            })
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
    if let Some(origin) = rule.domain_glob.as_deref() {
        return format!("web_fetch to `{}`", clean(origin));
    }
    if let Some(src) = rule.source_pattern.as_deref() {
        return format!("`{}`", sanitize_terminal_text(src));
    }
    format!("`{}`", sanitize_terminal_text(&rule.tool_pattern))
}

#[cfg(test)]
mod tests;
