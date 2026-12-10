#[cfg(unix)]
use crate::editor::is_raw_mode_active;
use crate::editor::{
    display_width, read_prompt_crossterm, read_single_approval_key_crossterm,
    select_menu_crossterm, watch_interrupt_crossterm, watch_interrupt_or_steer_crossterm,
    PromptOutcome,
};
use crate::markdown::sanitize_terminal_text;
use corin::core::sync::{Condvar, Mutex};
use corin::core::{run_blocking_io, BlockingError};
use corin::core::{BoxFuture, CancelToken};
use elfin_engine::{
    ApprovalDecision, ApprovalProvider, EngineError, EngineResult, SessionApprovalService,
    ToolCallContext,
};
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub trait TerminalIo: Send + Sync {
    fn is_tty(&self) -> bool;
    fn write_out(&self, text: &str);
    fn write_err(&self, text: &str);
    fn flush(&self);
    fn read_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>>;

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

    fn set_interrupt_watch_paused(&self, _paused: bool) {}

    fn wait_interrupt_watch_not_in_raw(&self) {}
}

struct InterruptWatchPauseGuard {
    io: Arc<dyn TerminalIo>,
}

impl InterruptWatchPauseGuard {
    fn new(io: Arc<dyn TerminalIo>) -> Self {
        io.set_interrupt_watch_paused(true);
        io.wait_interrupt_watch_not_in_raw();
        Self { io }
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
        #[cfg(unix)]
        if is_raw_mode_active() && text.contains('\n') {
            let mut normalized = String::with_capacity(text.len() + 8);
            let mut prev_cr = false;
            for ch in text.chars() {
                if ch == '\n' && !prev_cr {
                    normalized.push('\r');
                }
                normalized.push(ch);
                prev_cr = ch == '\r';
            }
            print!("{normalized}");
            return;
        }
        print!("{text}");
    }

    fn write_err(&self, text: &str) {
        #[cfg(unix)]
        if is_raw_mode_active() && text.contains('\n') {
            let mut normalized = String::with_capacity(text.len() + 8);
            let mut prev_cr = false;
            for ch in text.chars() {
                if ch == '\n' && !prev_cr {
                    normalized.push('\r');
                }
                normalized.push(ch);
                prev_cr = ch == '\r';
            }
            eprint!("{normalized}");
            return;
        }
        eprint!("{text}");
    }

    fn flush(&self) {
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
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
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
                read_prompt_crossterm(&prefix, prompt_cols, &hint, &hist, &cmds, &files, c)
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
            let fut = self.read_line(cancel);
            return Box::pin(async move {
                match fut.await? {
                    Some(line) => Ok(line.trim().chars().next()),
                    None => Ok(None),
                }
            });
        }
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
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
        Box::pin(async move {
            match run_blocking_io(cancel.clone(), move |c| {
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

    fn set_interrupt_watch_paused(&self, paused: bool) {
        self.interrupt_paused.store(paused, Ordering::Release);
    }

    fn wait_interrupt_watch_not_in_raw(&self) {
        let deadline = Instant::now() + Duration::from_millis(250);
        let mut guard = self.watcher_in_raw.0.lock();
        while *guard {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (g, wait_res) = self.watcher_in_raw.1.wait_timeout(guard, rem);
            guard = g;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    fn watch_interrupt(&self, cancel: CancelToken, stop: Arc<AtomicBool>) -> BoxFuture<()> {
        let paused = Arc::clone(&self.interrupt_paused);
        let watcher_in_raw = Arc::clone(&self.watcher_in_raw);
        Box::pin(async move {
            let _ = run_blocking_io(CancelToken::new(), move |_| {
                watch_interrupt_crossterm(&cancel, &stop, &paused, &watcher_in_raw);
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
        Box::pin(async move {
            let _ = run_blocking_io(CancelToken::new(), move |_| {
                watch_interrupt_or_steer_crossterm(
                    &cancel,
                    &stop,
                    &paused,
                    &watcher_in_raw,
                    Some(&steer_tx),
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
            if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
                out.push(preview_line("$", cmd));
            }
        }
        _ => {}
    }
    (!out.is_empty()).then(|| out.join("\n"))
}

pub struct TerminalApprovalProvider {
    approval_svc: Arc<SessionApprovalService>,
    io: Arc<dyn TerminalIo>,
    json_mode: bool,
}

impl TerminalApprovalProvider {
    pub fn new(approval_svc: Arc<SessionApprovalService>, io: Arc<dyn TerminalIo>) -> Self {
        Self::new_with_json(approval_svc, io, false)
    }

    pub fn new_with_json(
        approval_svc: Arc<SessionApprovalService>,
        io: Arc<dyn TerminalIo>,
        json_mode: bool,
    ) -> Self {
        Self {
            approval_svc,
            io,
            json_mode,
        }
    }
}

impl ApprovalProvider for TerminalApprovalProvider {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>> {
        let approval_svc = Arc::clone(&self.approval_svc);
        let io = Arc::clone(&self.io);
        let json_mode = self.json_mode;
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("approval prompt cancelled"));
            }
            if json_mode {
                return Ok(ApprovalDecision::Deny {
                    reason: "interactive approval unavailable in --json mode (use --permission-mode bypass or --dangerously-skip-permissions)".to_string(),
                });
            }
            let _pause = InterruptWatchPauseGuard::new(Arc::clone(&io));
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
            let mut choices = vec!["y=once".to_string()];
            if let Some(rule) = primary_suggestion.as_ref() {
                let scope_label = format_suggested_rule_label(rule);
                choices.push(format!("p=allow {scope_label}"));
            }
            choices.push("a=session".to_string());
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
                    'a' => {
                        approval_svc.allow_session_tool_sync(&req.session_id, &req.tool_name);
                        Ok(ApprovalDecision::Approve)
                    }
                    'm' if can_switch_auto => Ok(ApprovalDecision::ApproveAndSwitchMode(
                        elfin_ir::PermissionMode::Auto,
                    )),
                    'e' if can_switch_edits => Ok(ApprovalDecision::ApproveAndSwitchMode(
                        elfin_ir::PermissionMode::AcceptEdits,
                    )),
                    'b' if can_switch_bypass => Ok(ApprovalDecision::ApproveAndSwitchMode(
                        elfin_ir::PermissionMode::BypassPermissions,
                    )),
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
                        Err(EngineError::cancelled(msg))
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
}
