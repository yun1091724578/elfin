//! Interactive slash-command handlers, shared REPL state, and local quick-shell attachment
//! formatting extracted from `interactive.rs` to keep the REPL loop concise and modular.

use super::core::{engine_error_message, CliService, PermissionMode};
use crate::commands::{help_text, parse_reasoning_level, SlashCommand};
use crate::config::{resolve_ui_mode, ResolvedUiMode};
use crate::render::{HeaderState, Renderer};
use corin::core::{run_blocking_io, CancelToken};
use elfin_engine::{RunRequest, UserContent};

/// Maximum output bytes attached to the next prompt from a `!cmd` local quick shell run (32 KiB).
pub(crate) const MAX_LOCAL_SHELL_ATTACH_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalShellAttachment {
    pub(crate) text: String,
    pub(crate) secrets_redacted: bool,
    pub(crate) truncated: bool,
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn cap_head_tail_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    if max_bytes < 64 {
        let end = floor_char_boundary(text, max_bytes);
        return (text[..end].to_string(), true);
    }
    let marker_reserve = 64usize;
    let budget = max_bytes.saturating_sub(marker_reserve);
    let head_budget = budget / 2;
    let tail_budget = budget - head_budget;
    let head_end = floor_char_boundary(text, head_budget);
    let tail_start = ceil_char_boundary(text, text.len().saturating_sub(tail_budget));
    let omitted = tail_start.saturating_sub(head_end);
    (
        format!(
            "{}\n... [truncated {omitted} bytes] ...\n{}",
            &text[..head_end],
            &text[tail_start..]
        ),
        true,
    )
}

/// Redact secrets from both `cmd` and `output` and cap attached output bytes before injecting
/// local `!cmd` shell context into the next LLM turn.
pub(crate) fn format_local_shell_attachment(
    cmd: &str,
    output: &str,
    max_output_bytes: usize,
) -> LocalShellAttachment {
    let redacted_cmd = elfin_ir::redact_secrets_in_text(cmd);
    let redacted_output = elfin_ir::redact_secrets_in_text(output);
    let secrets_redacted = redacted_cmd != cmd || redacted_output != output;
    let (capped_output, truncated) = cap_head_tail_utf8(&redacted_output, max_output_bytes);
    LocalShellAttachment {
        text: format!("$ {redacted_cmd}\n{capped_output}"),
        secrets_redacted,
        truncated,
    }
}

#[derive(Debug, Clone, Copy)]
enum PermissionAction {
    SetMode(PermissionMode),
    ShowRules,
    ClearSession,
}

/// Transient output belongs to one conversation, even when the renderer is reused.
#[derive(Default)]
pub(super) struct ConversationView {
    pub(super) reply: String,
    pub(super) pending: Vec<String>,
}
impl ConversationView {
    pub(super) fn reset(&mut self, header: &mut HeaderState, renderer: &Renderer, id: &str) {
        *self = Self::default();
        header.session_id = id.to_owned();
        header.total_turns = 0;
        header.total_in = 0;
        header.total_out = 0;
        header.total_cache_read = 0;
        renderer.folds().clear();
    }
}

pub(super) struct InteractiveState {
    pub(super) renderer: Renderer,
    pub(super) session_id: String,
    pub(super) current_model: String,
    pub(super) permission_error: Option<String>,
    pub(super) header: HeaderState,
    pub(super) history_path: Option<std::path::PathBuf>,
    pub(super) history: Vec<String>,
    pub(super) workspace_files: Vec<String>,
    pub(super) active_settings: crate::settings::CliSettings,
    pub(super) runtime_api_key: Option<String>,
    pub(super) reasoning_effort: Option<elfin_ir::ReasoningEffort>,
    pub(super) view: ConversationView,
    pub(super) interactive_cancel: CancelToken,
    pub(super) sigint_rx: Option<tokio::sync::watch::Receiver<u64>>,
}

pub(super) enum SlashOutcome {
    Continue,
    Exit,
}

pub(super) async fn run_cancellable_by_sigint<T, F>(
    parent: &CancelToken,
    sigint_rx: &mut Option<tokio::sync::watch::Receiver<u64>>,
    f: impl FnOnce(CancelToken) -> F,
) -> (T, bool)
where
    F: std::future::Future<Output = T>,
{
    if let Some(rx) = sigint_rx.as_mut() {
        let _ = rx.borrow_and_update();
    }
    let action_cancel = parent.child();
    let fut = f(action_cancel.clone());
    tokio::pin!(fut);
    let mut interrupted = false;
    loop {
        if let Some(rx) = sigint_rx.as_mut() {
            tokio::select! {
                res = &mut fut => return (res, interrupted),
                changed = rx.changed() => {
                    if changed.is_ok() {
                        interrupted = true;
                        action_cancel.cancel();
                    } else {
                        return (fut.await, interrupted);
                    }
                }
            }
        } else {
            return (fut.await, false);
        }
    }
}

impl CliService {
    pub(super) async fn run_interactive_turn(
        &self,
        renderer: &Renderer,
        current_model: &str,
        req: RunRequest,
        header: &mut HeaderState,
        last_assistant_reply: &mut String,
        cancel: Option<CancelToken>,
    ) -> u8 {
        let summary = self
            .run_with_renderer(renderer, Some(current_model), req, cancel)
            .await;
        for content in summary.unconsumed_steers.iter().flatten() {
            if let elfin_ir::UserContent::Text { text } = content {
                renderer.render_info(&format!("Unapplied input (resend manually): {text}"));
            }
        }
        if let Some(draft) = self.io.take_pending_steer_draft() {
            renderer.render_info("preserved unfinished steer draft in prompt");
            self.io.set_prompt_prefill(Some(draft));
        }
        header.total_turns += summary.stats.turns;
        header.total_in += summary.stats.input_tokens;
        header.total_out += summary.stats.output_tokens;
        header.total_cache_read += summary.stats.cache_read_tokens;
        if !summary.assistant_text.trim().is_empty() {
            *last_assistant_reply = summary.assistant_text;
        }
        summary.exit_code
    }

    pub(super) async fn dispatch_slash_command(
        &self,
        cmd: SlashCommand,
        state: &mut InteractiveState,
    ) -> SlashOutcome {
        match cmd {
            SlashCommand::Help => {
                if state.renderer.mode() != ResolvedUiMode::Json {
                    self.io.write_out(&format!("{}\n", help_text()));
                    self.io.flush();
                }
            }
            SlashCommand::Exit => return SlashOutcome::Exit,
            SlashCommand::Sessions => {
                match self
                    .engine
                    .list_sessions_with(self.engine_call_opts())
                    .await
                {
                    Ok(response) => state
                        .renderer
                        .render_info(&format!("sessions: {:?}", response.session_ids)),
                    Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                }
            }
            SlashCommand::Resume(opt_id) => {
                self.handle_resume_slash_command(opt_id, state).await;
            }
            SlashCommand::New => {
                let id = format!("task-{}-{}", elfin_ir::now_ms(), std::process::id());
                match self
                    .engine
                    .list_sessions_with(self.engine_call_opts())
                    .await
                {
                    Ok(list) if !list.session_ids.contains(&id) && id != state.session_id => {
                        state.session_id = id;
                        state
                            .view
                            .reset(&mut state.header, &state.renderer, &state.session_id);
                        state
                            .renderer
                            .render_info(&format!("new session -> {}", state.session_id));
                    }
                    Ok(_) => state
                        .renderer
                        .render_error("session ID already exists, retry /new"),
                    Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                }
            }
            SlashCommand::Switch(target_id) => {
                if let Err(err) = self.validate_session_target(&target_id, false).await {
                    state.renderer.render_error(&err);
                } else {
                    state.session_id = target_id;
                    state
                        .view
                        .reset(&mut state.header, &state.renderer, &state.session_id);
                    state
                        .renderer
                        .render_info(&format!("switched session -> `{}`", state.session_id));
                }
            }
            SlashCommand::Compact => match self
                .engine
                .compact_session_with(
                    elfin_ir::SessionRequest {
                        session_id: state.session_id.clone(),
                    },
                    self.engine_call_opts(),
                )
                .await
            {
                Ok(summary) => state.renderer.render_info(&summary),
                Err(err) => state.renderer.render_error(&engine_error_message(&err)),
            },
            SlashCommand::Shell => {
                if self.config.read_only {
                    state
                        .renderer
                        .render_error("shell tool cannot be enabled in --read-only mode");
                } else if let Some(toggle) = &self.shell_toggle {
                    match toggle().await {
                        Ok(enabled) => state.renderer.render_info(&format!(
                            "shell tool {}",
                            if enabled { "enabled" } else { "disabled" }
                        )),
                        Err(e) => state.renderer.render_error(&e),
                    }
                } else {
                    state
                        .renderer
                        .render_error("shell toggle requires a workspace tools@1 plugin");
                }
            }
            SlashCommand::Reasoning(None) => {
                let label = state
                    .reasoning_effort
                    .map(|r| r.as_openai_str())
                    .unwrap_or("off");
                state
                    .renderer
                    .render_info(&format!("reasoning effort: {label}"));
            }
            SlashCommand::Reasoning(Some(raw)) => match parse_reasoning_level(&raw) {
                Ok(next) => {
                    state.reasoning_effort = next;
                    let label = state
                        .reasoning_effort
                        .map(|r| r.as_openai_str())
                        .unwrap_or("off");
                    state
                        .renderer
                        .render_info(&format!("reasoning effort -> {label}"));
                }
                Err(e) => state.renderer.render_error(&e),
            },
            SlashCommand::Fork(target_id) => {
                match self
                    .engine
                    .fork_session_with(
                        elfin_ir::SessionForkRequest {
                            source_session_id: state.session_id.clone(),
                            target_session_id: target_id.clone(),
                            up_to_message_count: None,
                        },
                        self.engine_call_opts(),
                    )
                    .await
                {
                    Ok(rep) => {
                        state.renderer.render_info(&format!(
                            "forked `{}` -> `{target_id}` (version={}, messages={})",
                            state.session_id, rep.version, rep.message_count
                        ));
                        state.session_id = target_id;
                        state
                            .view
                            .reset(&mut state.header, &state.renderer, &state.session_id);
                    }
                    Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                }
            }
            SlashCommand::Delete(del_id) => {
                match self
                    .engine
                    .delete_session_with(
                        elfin_ir::SessionDeleteRequest {
                            session_id: del_id.clone(),
                        },
                        self.engine_call_opts(),
                    )
                    .await
                {
                    Ok(response) => {
                        if response.deleted {
                            self.clear_guidance_delivered(&del_id);
                            if del_id == state.session_id {
                                state.view.reset(
                                    &mut state.header,
                                    &state.renderer,
                                    &state.session_id,
                                );
                            }
                        }
                        state.renderer.render_info(&format!(
                            "delete `{del_id}`: deleted={}",
                            response.deleted
                        ))
                    }
                    Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                }
            }
            SlashCommand::Copy => {
                if state.view.reply.trim().is_empty() {
                    state
                        .renderer
                        .render_error("nothing to copy yet (no assistant reply in this session)");
                } else {
                    let reply = state.view.reply.clone();
                    let (copy_res, _) = run_cancellable_by_sigint(
                        &state.interactive_cancel,
                        &mut state.sigint_rx,
                        |action_cancel| self.copy_to_clipboard(reply, action_cancel),
                    )
                    .await;
                    match copy_res {
                        Ok(()) => state.renderer.render_info(&format!(
                            "copied last reply ({} chars) to clipboard",
                            state.view.reply.chars().count()
                        )),
                        Err(e) => state.renderer.render_error(&e),
                    }
                }
            }
            SlashCommand::LocalShell {
                cmd,
                inject_context,
            } => {
                self.handle_local_shell_slash_command(cmd, inject_context, state)
                    .await;
            }
            SlashCommand::Model(opt_model) => {
                self.handle_model_slash_command(opt_model, state).await;
            }
            SlashCommand::Settings(cmd) => {
                let mut settings_session = super::settings_flow::SettingsSession {
                    active: &mut state.active_settings,
                    runtime_api_key: &mut state.runtime_api_key,
                    current_model: &mut state.current_model,
                    header: &mut state.header,
                };
                let (_, interrupted) = run_cancellable_by_sigint(
                    &state.interactive_cancel,
                    &mut state.sigint_rx,
                    |action_cancel| {
                        self.handle_settings(
                            cmd,
                            &state.renderer,
                            &mut settings_session,
                            action_cancel,
                        )
                    },
                )
                .await;
                if interrupted && !state.interactive_cancel.is_cancelled() {
                    state.renderer.render_info("settings prompt cancelled");
                }
            }
            SlashCommand::Expand(arg) => {
                self.handle_expand_command(&state.renderer, arg).await;
            }
            SlashCommand::ToggleThinking => {
                let next = !state.renderer.show_thinking();
                state.renderer.set_show_thinking(next);
                state.renderer.render_info(&format!(
                    "thinking output {}",
                    if next { "enabled" } else { "hidden" }
                ));
            }
            SlashCommand::Permissions(target) => {
                self.handle_permissions_slash_command(target, state).await;
            }
            SlashCommand::SwitchMode(mode) => {
                let resolved =
                    resolve_ui_mode(mode, self.io.is_tty(), false, self.config.json_output);
                state.renderer.set_mode(resolved);
                state.header.mode = resolved;
                state.renderer.render_banner(&state.header);
            }
            SlashCommand::Clear => {
                state.renderer.clear_screen(&state.header);
            }
            SlashCommand::Image { path, prompt } => {
                self.handle_image_slash_command(path, prompt, state).await;
            }
            SlashCommand::Unknown(raw) => {
                state
                    .renderer
                    .render_error(&format!("unknown command `{raw}` (try /help)"));
            }
        }
        SlashOutcome::Continue
    }

    async fn handle_resume_slash_command(
        &self,
        opt_id: Option<String>,
        state: &mut InteractiveState,
    ) {
        let chosen = match opt_id {
            Some(id) => Some(id),
            None => {
                if state.renderer.mode() == ResolvedUiMode::Json {
                    state.renderer.render_error(
                        "/resume selector requires interactive mode (use /resume <id> with --json)",
                    );
                    None
                } else {
                    match self.pick_session_interactive(&state.session_id).await {
                        Ok(sel) => sel,
                        Err(e) => {
                            state.renderer.render_error(&e);
                            None
                        }
                    }
                }
            }
        };
        if let Some(target_id) = chosen {
            if let Err(err) = self.validate_session_target(&target_id, true).await {
                state.renderer.render_error(&err);
                return;
            }
            state.session_id = target_id;
            state
                .view
                .reset(&mut state.header, &state.renderer, &state.session_id);
            state
                .renderer
                .render_info(&format!("resumed session -> `{}`", state.session_id));
        }
    }

    async fn handle_local_shell_slash_command(
        &self,
        cmd: String,
        inject_context: bool,
        state: &mut InteractiveState,
    ) {
        let (shell_res, interrupted) = run_cancellable_by_sigint(
            &state.interactive_cancel,
            &mut state.sigint_rx,
            |action_cancel| self.run_local_quick_shell(cmd.clone(), action_cancel),
        )
        .await;
        match shell_res {
            Ok(output) => {
                let display_body = format!("$ {cmd}\n{output}");
                if state.renderer.mode() != ResolvedUiMode::Json {
                    self.io.write_out_sanitized(&format!("{display_body}\n"));
                    self.io.flush();
                }
                if inject_context {
                    let attachment =
                        format_local_shell_attachment(&cmd, &output, MAX_LOCAL_SHELL_ATTACH_BYTES);
                    state.view.pending.push(attachment.text);
                    let notice = match (attachment.secrets_redacted, attachment.truncated) {
                        (true, true) => {
                            "attached command output to next prompt (secrets redacted and output truncated before attaching to next turn; use `!!cmd` for local-only)"
                        }
                        (true, false) => {
                            "attached command output to next prompt (secrets redacted before attaching to next turn; use `!!cmd` for local-only)"
                        }
                        (false, true) => {
                            "attached command output to next prompt (output truncated before attaching to next turn; use `!!cmd` for local-only)"
                        }
                        (false, false) => {
                            "attached command output to next prompt (use `!!cmd` for local-only)"
                        }
                    };
                    state.renderer.render_info(notice);
                }
            }
            Err(_) if interrupted && !state.interactive_cancel.is_cancelled() => {
                state.renderer.render_info("command interrupted");
            }
            Err(e) => state.renderer.render_error(&e),
        }
    }

    async fn handle_model_slash_command(
        &self,
        opt_model: Option<String>,
        state: &mut InteractiveState,
    ) {
        let chosen = match opt_model {
            Some(id) => Some(id),
            None => {
                if state.renderer.mode() == ResolvedUiMode::Json {
                    state.renderer.render_error(
                        "/model selector requires interactive mode (use /model <id> with --json)",
                    );
                    None
                } else {
                    let (pick_res, interrupted) = run_cancellable_by_sigint(
                        &state.interactive_cancel,
                        &mut state.sigint_rx,
                        |action_cancel| {
                            self.pick_model_interactive(
                                &state.current_model,
                                &state.active_settings,
                                action_cancel,
                            )
                        },
                    )
                    .await;
                    match pick_res {
                        Ok(sel) => sel,
                        Err(_) if interrupted && !state.interactive_cancel.is_cancelled() => {
                            state.renderer.render_info("model selection cancelled");
                            None
                        }
                        Err(e) => {
                            state.renderer.render_error(&e);
                            None
                        }
                    }
                }
            }
        };
        if let Some(next_model) = chosen {
            let mut next = state.active_settings.clone();
            next.model = Some(next_model);
            match self
                .apply_and_persist_settings(
                    &state.active_settings,
                    &next,
                    state.runtime_api_key.as_deref(),
                    state.runtime_api_key.as_deref(),
                    &mut state.current_model,
                    &mut state.header,
                )
                .await
            {
                Ok(_) => {
                    state.active_settings = next;
                    state
                        .renderer
                        .render_info(&format!("switched model to `{}`", state.current_model));
                }
                Err(e) => state.renderer.render_error(&e),
            }
        }
    }

    async fn handle_permissions_slash_command(
        &self,
        target: Option<String>,
        state: &mut InteractiveState,
    ) {
        let action = match target {
            Some(raw) => {
                let lower = raw.trim().to_ascii_lowercase();
                match lower.as_str() {
                    "rules" | "list" | "status" => Some(PermissionAction::ShowRules),
                    "clear" | "reset" => Some(PermissionAction::ClearSession),
                    _ => match PermissionMode::parse_cli(&raw) {
                        Some(m) => Some(PermissionAction::SetMode(m)),
                        None => {
                            state.renderer.render_error(&format!(
                                "unknown /permissions action `{raw}` (use: auto | accept-edits | bypass | rules | clear)"
                            ));
                            None
                        }
                    },
                }
            }
            None => {
                let cur = state.header.permission_mode;
                let mut items: Vec<String> = PermissionMode::ALL
                    .into_iter()
                    .map(|m| {
                        let mark = if Some(m) == cur { " [active]" } else { "" };
                        format!("{}{} — {}", m.label(), mark, m.description())
                    })
                    .collect();
                items.push("Inspect active rules & audit status (/permissions rules)".to_string());
                items.push("Clear current session rules (/permissions clear)".to_string());
                match self
                    .io
                    .select_menu("Permissions", &items, self.lifecycle_cancel.clone())
                    .await
                {
                    Ok(Some(idx)) if idx < PermissionMode::ALL.len() => {
                        Some(PermissionAction::SetMode(PermissionMode::ALL[idx]))
                    }
                    Ok(Some(idx)) if idx == PermissionMode::ALL.len() => {
                        Some(PermissionAction::ShowRules)
                    }
                    Ok(Some(idx)) if idx == PermissionMode::ALL.len() + 1 => {
                        Some(PermissionAction::ClearSession)
                    }
                    Ok(_) => None,
                    Err(e) => {
                        state
                            .renderer
                            .render_error(&format!("permission picker error: {e}"));
                        None
                    }
                }
            }
        };
        match action {
            Some(PermissionAction::SetMode(next_mode)) => {
                match self.set_permission_mode(next_mode).await {
                    Ok(applied) => {
                        state.header.permission_mode = Some(applied);
                        state.renderer.render_info(&format!(
                            "permission mode -> {} ({})",
                            applied.label(),
                            applied.description()
                        ));
                    }
                    Err(err) => {
                        state
                            .renderer
                            .render_error(&format!("failed switching permission mode: {err}"));
                    }
                }
            }
            Some(PermissionAction::ShowRules) => {
                self.render_permission_rules_and_audit(
                    &state.renderer,
                    state.header.permission_mode,
                    &state.session_id,
                )
                .await;
            }
            Some(PermissionAction::ClearSession) => {
                match self.clear_session_permission_rules(&state.session_id).await {
                    Ok(true) => state.renderer.render_info(&format!(
                        "cleared session permission rules for `{}`",
                        state.session_id
                    )),
                    Ok(false) => state.renderer.render_info(&format!(
                        "no active session permission rules for `{}`",
                        state.session_id
                    )),
                    Err(err) => state
                        .renderer
                        .render_error(&format!("failed clearing session rules: {err}")),
                }
            }
            None => {}
        }
    }

    async fn handle_image_slash_command(
        &self,
        path: String,
        prompt: String,
        state: &mut InteractiveState,
    ) {
        let path_clone = path.clone();
        let loaded = run_blocking_io(self.lifecycle_cancel.clone(), move |_| {
            elfin_tools::load_image_from_path(std::path::Path::new(&path_clone), 2 * 1024 * 1024)
                .map_err(|e| e.to_string())
        })
        .await;
        match loaded {
            Ok(Ok(img)) => {
                let mut req = RunRequest::user_text(&state.session_id, prompt);
                req.input.push(UserContent::Image(img));
                req.read_only_mode = self.config.read_only;
                let _ = run_cancellable_by_sigint(
                    &state.interactive_cancel,
                    &mut state.sigint_rx,
                    |turn_cancel| {
                        self.run_interactive_turn(
                            &state.renderer,
                            &state.current_model,
                            req,
                            &mut state.header,
                            &mut state.view.reply,
                            Some(turn_cancel),
                        )
                    },
                )
                .await;
            }
            Ok(Err(err)) => state.renderer.render_error(&format!("image error: {err}")),
            Err(err) => state
                .renderer
                .render_error(&format!("image error: {err:?}")),
        }
    }

    async fn render_permission_rules_and_audit(
        &self,
        renderer: &Renderer,
        active_mode: Option<PermissionMode>,
        current_session_id: &str,
    ) {
        let mode_label = active_mode
            .map(PermissionMode::label)
            .unwrap_or("unmounted");
        let mut lines = vec![format!("Permission mode: {mode_label}")];
        match self.permission_audit_status().await {
            Ok(audit) => {
                if audit.enabled {
                    let path = audit.path.as_deref().unwrap_or("<unknown>");
                    let mut status = format!(
                        "Audit log: {path} (written={}, dropped={}, write_errors={})",
                        audit.written, audit.dropped, audit.write_errors
                    );
                    if audit.dropped > 0 || audit.write_errors > 0 {
                        status.push_str(" [WARNING: audit events lost]");
                    }
                    lines.push(status);
                } else {
                    lines.push("Audit log: disabled".to_string());
                }
            }
            Err(err) => {
                lines.push(format!("Audit log: unavailable ({err})"));
            }
        }
        match self.list_permission_rules().await {
            Ok(rules) => {
                if rules.is_empty() {
                    lines.push("Active rules: none".to_string());
                } else {
                    lines.push(format!("Active rules ({}):", rules.len()));
                    for r in &rules {
                        let mut parts = vec![format!(
                            "  - [{:?} {:?}] {} tool={}",
                            r.effect, r.scope, r.id, r.tool_pattern
                        )];
                        if let Some(prefix) = r.command_prefix.as_deref() {
                            parts.push(format!("prefix=`{prefix}`"));
                        }
                        if let Some(glob) = r.path_glob.as_deref() {
                            parts.push(format!("path=`{glob}`"));
                        }
                        if let Some(src) = r.source_pattern.as_deref() {
                            parts.push(format!("source=`{src}`"));
                        }
                        if let Some(dom) = r.domain_glob.as_deref() {
                            parts.push(format!("domain=`{dom}`"));
                        }
                        if let Some(sid) = r.session_id.as_deref() {
                            let tag = if sid == current_session_id {
                                format!("session={sid} (current)")
                            } else {
                                format!("session={sid}")
                            };
                            parts.push(tag);
                        }
                        lines.push(parts.join(" "));
                    }
                }
            }
            Err(err) => {
                renderer.render_error(&format!("failed listing permission rules: {err}"));
                return;
            }
        }
        renderer.render_info(&lines.join("\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m3_local_shell_attachment_redacts_cmd_and_output_and_caps_utf8_size() {
        let cmd = "curl -H 'Authorization: Bearer tok_secret_1234567890' https://alice:pw@api.local/v1?key=xyz";
        let output = "API_KEY=sk-proj-1234567890abcdef123456\nsafe output line";
        let att = format_local_shell_attachment(cmd, output, MAX_LOCAL_SHELL_ATTACH_BYTES);
        assert!(att.secrets_redacted);
        assert!(!att.truncated);
        assert!(!att.text.contains("tok_secret_1234567890"));
        assert!(!att.text.contains("alice:pw"));
        assert!(!att.text.contains("sk-proj-1234567890abcdef123456"));
        assert!(att.text.contains("safe output line"));

        // Oversized multi-byte UTF-8 output is capped via head+tail truncation without panicking.
        let huge = format!("HEAD_MARKER_{}_TAIL_MARKER", "中".repeat(20_000));
        let capped = format_local_shell_attachment("echo big", &huge, MAX_LOCAL_SHELL_ATTACH_BYTES);
        assert!(!capped.secrets_redacted);
        assert!(capped.truncated);
        assert!(capped.text.contains("HEAD_MARKER_"));
        assert!(capped.text.contains("_TAIL_MARKER"));
        assert!(capped.text.contains("truncated"));
        let (_, attached_out) = capped.text.split_once('\n').expect("cmd + output newline");
        assert!(
            attached_out.len() <= MAX_LOCAL_SHELL_ATTACH_BYTES,
            "attached output {} exceeds cap {}",
            attached_out.len(),
            MAX_LOCAL_SHELL_ATTACH_BYTES
        );
    }
}
