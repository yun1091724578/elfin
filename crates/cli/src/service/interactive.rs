use super::core::{engine_error_message, CliService, PermissionMode, SessionResumeState};
use crate::commands::{
    help_text, parse_reasoning_level, parse_slash_command, SlashCommand, SLASH_COMMAND_CATALOG,
};
use crate::config::{resolve_ui_mode, ResolvedUiMode};
use crate::editor::{
    append_history_sync, default_history_path, load_history_sync, scan_workspace_files_sync,
    should_record_history, PromptOutcome,
};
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
struct ConversationView {
    reply: String,
    pending: Vec<String>,
}
impl ConversationView {
    fn reset(&mut self, header: &mut HeaderState, renderer: &Renderer, id: &str) {
        *self = Self::default();
        header.session_id = id.to_owned();
        header.total_turns = 0;
        header.total_in = 0;
        header.total_out = 0;
        header.total_cache_read = 0;
        renderer.folds().clear();
    }
}

async fn run_cancellable_by_sigint<T, F>(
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
    async fn permission_snapshot(
        &self,
        renderer: &Renderer,
        last_error: &mut Option<String>,
    ) -> Option<PermissionMode> {
        match self.current_permission_mode().await {
            Ok(mode) => {
                *last_error = None;
                mode
            }
            Err(err) => {
                let error = corin::core::to_error_payload(err.as_ref());
                if last_error.as_ref() != Some(&error.error) {
                    renderer.render_error(&format!("permission@1::get_mode: {}", error.error));
                    *last_error = Some(error.error);
                }
                None
            }
        }
    }

    async fn run_interactive_turn(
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

    pub async fn run_interactive(&self, resume: bool) -> u8 {
        self.run_interactive_with_signals(resume, CancelToken::new(), None)
            .await
    }

    pub async fn run_interactive_with_cancel(&self, resume: bool, cancel: CancelToken) -> u8 {
        self.run_interactive_with_signals(resume, cancel, None)
            .await
    }

    /// Run the interactive REPL loop where `cancel` represents fatal shutdown (`SIGTERM`/`SIGHUP`
    /// or lifecycle close) and `sigint_rx` delivers interactive `Ctrl+C` ticks that cancel only
    /// the active cooked prompt, local quick shell (`!cmd`), or in-flight turn without terminating
    /// the REPL.
    pub async fn run_interactive_with_signals(
        &self,
        resume: bool,
        cancel: CancelToken,
        mut sigint_rx: Option<tokio::sync::watch::Receiver<u64>>,
    ) -> u8 {
        let interactive_cancel = CancelToken::link_all([&self.lifecycle_cancel, &cancel]);
        let mut renderer = self.build_renderer(false);
        let mut session_id = match self.initial_session_id().await {
            Ok(id) => id,
            Err(err) => {
                renderer.render_error(&err);
                return 1;
            }
        };
        let mut current_model = self
            .config
            .model
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let mut permission_error = None;
        let perm_mode = self
            .permission_snapshot(&renderer, &mut permission_error)
            .await;
        let ca_cert =
            elfin_provider::resolve_ca_cert_with_source(self.config.ca_cert_path.as_deref())
                .map(|(path, src)| (path.to_string_lossy().into_owned(), src));
        let mut header = HeaderState {
            model: current_model.clone(),
            session_id: session_id.clone(),
            mode: renderer.mode(),
            workspace: self.config.workspace_label.clone(),
            isolated_tools: self.config.isolated_tools,
            read_only: self.config.read_only,
            permission_mode: perm_mode,
            sandbox_status: self.config.sandbox_status.clone(),
            sandbox_proxy_summary: self.config.sandbox_proxy_summary.clone(),
            ca_cert,
            total_turns: 0,
            total_in: 0,
            total_out: 0,
            total_cache_read: 0,
        };
        let history_path = self
            .config
            .settings_path
            .as_ref()
            .and_then(|_| default_history_path());
        let mut history = if let Some(hp) = history_path.clone() {
            run_blocking_io(CancelToken::new(), move |_| load_history_sync(&hp))
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let workspace_files = if let Some(ws) = self.config.workspace_label.clone() {
            let ws_path = std::path::PathBuf::from(ws);
            run_blocking_io(CancelToken::new(), move |_| {
                scan_workspace_files_sync(&ws_path, 4000)
            })
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut active_settings = self.load_initial_settings(&current_model).await;
        let mut runtime_api_key = self.runtime_api_key.clone();
        let mut reasoning_effort: Option<elfin_ir::ReasoningEffort> = None;
        let mut view = ConversationView::default();
        renderer.render_banner(&header);
        if self.config.continue_latest && session_id != self.config.session_id {
            renderer.render_info(&format!("continued latest session -> `{session_id}`"));
        }
        if self.provider_client.is_some()
            && !self.settings_have_key(&Self::effective_settings(
                &active_settings,
                runtime_api_key.as_deref(),
            ))
        {
            renderer.render_info(
                "No API key configured. Run `/settings setup` or `/settings api_key <key>` (persisted to settings.json).",
            );
        }

        if resume {
            match self.inspect_session_resume_state(&session_id).await {
                Ok(SessionResumeState::NeedsResume { .. }) => {
                    renderer.render_info(&format!("resuming session `{session_id}`"));
                    let mut req = RunRequest::resume(&session_id);
                    req.read_only_mode = self.config.read_only;
                    let _ = run_cancellable_by_sigint(
                        &interactive_cancel,
                        &mut sigint_rx,
                        |turn_cancel| {
                            self.run_interactive_turn(
                                &renderer,
                                &current_model,
                                req,
                                &mut header,
                                &mut view.reply,
                                Some(turn_cancel),
                            )
                        },
                    )
                    .await;
                }
                Ok(SessionResumeState::Settled { message_count }) => {
                    renderer.render_info(&format!(
                        "resumed session `{session_id}` ({message_count} messages; ready for next turn)"
                    ));
                }
                Ok(SessionResumeState::Empty) => {
                    renderer
                        .render_info(&format!("session `{session_id}` is empty; ready for input"));
                }
                Err(err) => renderer.render_error(&err),
            }
        }

        let mut last_exit_code = 0u8;
        loop {
            if interactive_cancel.is_cancelled() {
                return 130;
            }
            header.permission_mode = self
                .permission_snapshot(&renderer, &mut permission_error)
                .await;
            let prefix = renderer.prompt_prefix(&session_id);
            let mode_hint = format!(
                "perm: {}  |  Shift+Tab: switch  |  /permissions  |  Shift+Enter: newline  |  Tab: complete",
                header.permission_mode.map_or("unknown", |mode| mode.label())
            );
            let (prompt_res, prompt_interrupted) =
                run_cancellable_by_sigint(&interactive_cancel, &mut sigint_rx, |prompt_cancel| {
                    self.io.read_prompt(
                        &prefix,
                        &mode_hint,
                        &history,
                        SLASH_COMMAND_CATALOG,
                        &workspace_files,
                        prompt_cancel,
                    )
                })
                .await;
            let outcome = match prompt_res {
                Ok(o) => o,
                Err(err) => {
                    if interactive_cancel.is_cancelled() {
                        return 130;
                    }
                    if prompt_interrupted {
                        PromptOutcome::Interrupt
                    } else {
                        renderer.render_error(&err);
                        return 1;
                    }
                }
            };
            let line = match outcome {
                PromptOutcome::Submit(l) => l,
                PromptOutcome::CyclePermissionMode => {
                    match self.cycle_permission_mode_rpc().await {
                        Ok(next_mode) => {
                            header.permission_mode = Some(next_mode);
                            renderer.render_info(&format!(
                                "permission mode -> {} ({})",
                                next_mode.label(),
                                next_mode.description()
                            ));
                        }
                        Err(err) => {
                            renderer
                                .render_error(&format!("failed switching permission mode: {err}"));
                        }
                    }
                    continue;
                }
                PromptOutcome::OpenFoldInspector => {
                    self.handle_expand_command(&renderer, None).await;
                    continue;
                }
                PromptOutcome::Interrupt => {
                    renderer.render_info("Ctrl+D or /exit to quit");
                    continue;
                }
                PromptOutcome::Eof => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if should_record_history(trimmed) {
                history.push(elfin_ir::redact_secrets_in_text(trimmed));
            }
            if let Some(hp) = history_path.clone() {
                let entry = trimmed.to_string();
                let _ = run_blocking_io(CancelToken::new(), move |_| {
                    append_history_sync(&hp, &entry);
                })
                .await;
            }

            if let Some(cmd) = parse_slash_command(trimmed) {
                match cmd {
                    SlashCommand::Help => {
                        if renderer.mode() != ResolvedUiMode::Json {
                            self.io.write_out(&format!("{}\n", help_text()));
                            self.io.flush();
                        }
                    }
                    SlashCommand::Exit => break,
                    SlashCommand::Sessions => {
                        match self
                            .engine
                            .list_sessions_with(self.engine_call_opts())
                            .await
                        {
                            Ok(response) => renderer
                                .render_info(&format!("sessions: {:?}", response.session_ids)),
                            Err(err) => renderer.render_error(&engine_error_message(&err)),
                        }
                    }
                    SlashCommand::Resume(opt_id) => {
                        let chosen = match opt_id {
                            Some(id) => Some(id),
                            None => {
                                if renderer.mode() == ResolvedUiMode::Json {
                                    renderer.render_error(
                                        "/resume selector requires interactive mode (use /resume <id> with --json)",
                                    );
                                    None
                                } else {
                                    match self.pick_session_interactive(&session_id).await {
                                        Ok(sel) => sel,
                                        Err(e) => {
                                            renderer.render_error(&e);
                                            None
                                        }
                                    }
                                }
                            }
                        };
                        if let Some(target_id) = chosen {
                            if let Err(err) = self.validate_session_target(&target_id, true).await {
                                renderer.render_error(&err);
                                continue;
                            }
                            session_id = target_id;
                            view.reset(&mut header, &renderer, &session_id);
                            renderer.render_info(&format!("resumed session -> `{session_id}`"));
                        }
                    }
                    SlashCommand::New => {
                        let id = format!("task-{}-{}", elfin_ir::now_ms(), std::process::id());
                        match self
                            .engine
                            .list_sessions_with(self.engine_call_opts())
                            .await
                        {
                            Ok(list) if !list.session_ids.contains(&id) && id != session_id => {
                                session_id = id;
                                view.reset(&mut header, &renderer, &session_id);
                                renderer.render_info(&format!("new session -> {session_id}"));
                            }
                            Ok(_) => renderer.render_error("session ID already exists, retry /new"),
                            Err(err) => renderer.render_error(&engine_error_message(&err)),
                        }
                    }
                    SlashCommand::Switch(target_id) => {
                        if let Err(err) = self.validate_session_target(&target_id, false).await {
                            renderer.render_error(&err);
                            continue;
                        }
                        session_id = target_id;
                        view.reset(&mut header, &renderer, &session_id);
                        renderer.render_info(&format!("switched session -> `{session_id}`"));
                    }
                    SlashCommand::Compact => match self
                        .engine
                        .compact_session_with(
                            elfin_ir::SessionRequest {
                                session_id: session_id.clone(),
                            },
                            self.engine_call_opts(),
                        )
                        .await
                    {
                        Ok(summary) => renderer.render_info(&summary),
                        Err(err) => renderer.render_error(&engine_error_message(&err)),
                    },
                    SlashCommand::Shell => {
                        if self.config.read_only {
                            renderer
                                .render_error("shell tool cannot be enabled in --read-only mode");
                        } else if let Some(toggle) = &self.shell_toggle {
                            match toggle().await {
                                Ok(enabled) => renderer.render_info(&format!(
                                    "shell tool {}",
                                    if enabled { "enabled" } else { "disabled" }
                                )),
                                Err(e) => renderer.render_error(&e),
                            }
                        } else {
                            renderer
                                .render_error("shell toggle requires a workspace tools@1 plugin");
                        }
                    }
                    SlashCommand::Reasoning(None) => {
                        let label = reasoning_effort.map(|r| r.as_openai_str()).unwrap_or("off");
                        renderer.render_info(&format!("reasoning effort: {label}"));
                    }
                    SlashCommand::Reasoning(Some(raw)) => match parse_reasoning_level(&raw) {
                        Ok(next) => {
                            reasoning_effort = next;
                            let label =
                                reasoning_effort.map(|r| r.as_openai_str()).unwrap_or("off");
                            renderer.render_info(&format!("reasoning effort -> {label}"));
                        }
                        Err(e) => renderer.render_error(&e),
                    },
                    SlashCommand::Fork(target_id) => {
                        match self
                            .engine
                            .fork_session_with(
                                elfin_ir::SessionForkRequest {
                                    source_session_id: session_id.clone(),
                                    target_session_id: target_id.clone(),
                                    up_to_message_count: None,
                                },
                                self.engine_call_opts(),
                            )
                            .await
                        {
                            Ok(rep) => {
                                renderer.render_info(&format!(
                                    "forked `{session_id}` -> `{target_id}` (version={}, messages={})",
                                    rep.version, rep.message_count
                                ));
                                session_id = target_id;
                                view.reset(&mut header, &renderer, &session_id);
                            }
                            Err(err) => renderer.render_error(&engine_error_message(&err)),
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
                                    if del_id == session_id {
                                        view.reset(&mut header, &renderer, &session_id);
                                    }
                                }
                                renderer.render_info(&format!(
                                    "delete `{del_id}`: deleted={}",
                                    response.deleted
                                ))
                            }
                            Err(err) => renderer.render_error(&engine_error_message(&err)),
                        }
                    }
                    SlashCommand::Copy => {
                        if view.reply.trim().is_empty() {
                            renderer.render_error(
                                "nothing to copy yet (no assistant reply in this session)",
                            );
                        } else {
                            let (copy_res, _) = run_cancellable_by_sigint(
                                &interactive_cancel,
                                &mut sigint_rx,
                                |action_cancel| {
                                    self.copy_to_clipboard(view.reply.clone(), action_cancel)
                                },
                            )
                            .await;
                            match copy_res {
                                Ok(()) => renderer.render_info(&format!(
                                    "copied last reply ({} chars) to clipboard",
                                    view.reply.chars().count()
                                )),
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                    }
                    SlashCommand::LocalShell {
                        cmd,
                        inject_context,
                    } => {
                        let (shell_res, interrupted) = run_cancellable_by_sigint(
                            &interactive_cancel,
                            &mut sigint_rx,
                            |action_cancel| self.run_local_quick_shell(cmd.clone(), action_cancel),
                        )
                        .await;
                        match shell_res {
                            Ok(output) => {
                                let display_body = format!("$ {cmd}\n{output}");
                                if renderer.mode() != ResolvedUiMode::Json {
                                    self.io.write_out_sanitized(&format!("{display_body}\n"));
                                    self.io.flush();
                                }
                                if inject_context {
                                    let attachment = format_local_shell_attachment(
                                        &cmd,
                                        &output,
                                        MAX_LOCAL_SHELL_ATTACH_BYTES,
                                    );
                                    view.pending.push(attachment.text);
                                    let notice = match (
                                        attachment.secrets_redacted,
                                        attachment.truncated,
                                    ) {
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
                                    renderer.render_info(notice);
                                }
                            }
                            Err(_) if interrupted && !interactive_cancel.is_cancelled() => {
                                renderer.render_info("command interrupted");
                            }
                            Err(e) => renderer.render_error(&e),
                        }
                    }
                    SlashCommand::Model(opt_model) => {
                        let chosen = match opt_model {
                            Some(id) => Some(id),
                            None => {
                                if renderer.mode() == ResolvedUiMode::Json {
                                    renderer.render_error(
                                        "/model selector requires interactive mode (use /model <id> with --json)",
                                    );
                                    None
                                } else {
                                    let (pick_res, interrupted) = run_cancellable_by_sigint(
                                        &interactive_cancel,
                                        &mut sigint_rx,
                                        |action_cancel| {
                                            self.pick_model_interactive(
                                                &current_model,
                                                &active_settings,
                                                action_cancel,
                                            )
                                        },
                                    )
                                    .await;
                                    match pick_res {
                                        Ok(sel) => sel,
                                        Err(_)
                                            if interrupted
                                                && !interactive_cancel.is_cancelled() =>
                                        {
                                            renderer.render_info("model selection cancelled");
                                            None
                                        }
                                        Err(e) => {
                                            renderer.render_error(&e);
                                            None
                                        }
                                    }
                                }
                            }
                        };
                        if let Some(next_model) = chosen {
                            let mut next = active_settings.clone();
                            next.model = Some(next_model.clone());
                            match self
                                .apply_and_persist_settings(
                                    &active_settings,
                                    &next,
                                    runtime_api_key.as_deref(),
                                    runtime_api_key.as_deref(),
                                    &mut current_model,
                                    &mut header,
                                )
                                .await
                            {
                                Ok(_) => {
                                    active_settings = next;
                                    renderer.render_info(&format!(
                                        "switched model to `{current_model}`"
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                    }
                    SlashCommand::Settings(cmd) => {
                        let mut settings_session = super::settings_flow::SettingsSession {
                            active: &mut active_settings,
                            runtime_api_key: &mut runtime_api_key,
                            current_model: &mut current_model,
                            header: &mut header,
                        };
                        let (_, interrupted) = run_cancellable_by_sigint(
                            &interactive_cancel,
                            &mut sigint_rx,
                            |action_cancel| {
                                self.handle_settings(
                                    cmd,
                                    &renderer,
                                    &mut settings_session,
                                    action_cancel,
                                )
                            },
                        )
                        .await;
                        if interrupted && !interactive_cancel.is_cancelled() {
                            renderer.render_info("settings prompt cancelled");
                        }
                    }
                    SlashCommand::Expand(arg) => {
                        self.handle_expand_command(&renderer, arg).await;
                    }
                    SlashCommand::ToggleThinking => {
                        let next = !renderer.show_thinking();
                        renderer.set_show_thinking(next);
                        renderer.render_info(&format!(
                            "thinking output {}",
                            if next { "enabled" } else { "hidden" }
                        ));
                    }
                    SlashCommand::Permissions(target) => {
                        let action = match target {
                            Some(raw) => {
                                let lower = raw.trim().to_ascii_lowercase();
                                match lower.as_str() {
                                    "rules" | "list" | "status" => {
                                        Some(PermissionAction::ShowRules)
                                    }
                                    "clear" | "reset" => Some(PermissionAction::ClearSession),
                                    _ => match PermissionMode::parse_cli(&raw) {
                                        Some(m) => Some(PermissionAction::SetMode(m)),
                                        None => {
                                            renderer.render_error(&format!(
                                                "unknown /permissions action `{raw}` (use: auto | accept-edits | bypass | rules | clear)"
                                            ));
                                            None
                                        }
                                    },
                                }
                            }
                            None => {
                                let cur = header.permission_mode;
                                let mut items: Vec<String> = PermissionMode::ALL
                                    .into_iter()
                                    .map(|m| {
                                        let mark = if Some(m) == cur { " [active]" } else { "" };
                                        format!("{}{} — {}", m.label(), mark, m.description())
                                    })
                                    .collect();
                                items.push(
                                    "Inspect active rules & audit status (/permissions rules)"
                                        .to_string(),
                                );
                                items.push(
                                    "Clear current session rules (/permissions clear)".to_string(),
                                );
                                match self
                                    .io
                                    .select_menu(
                                        "Permissions",
                                        &items,
                                        self.lifecycle_cancel.clone(),
                                    )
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
                                        renderer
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
                                        header.permission_mode = Some(applied);
                                        renderer.render_info(&format!(
                                            "permission mode -> {} ({})",
                                            applied.label(),
                                            applied.description()
                                        ));
                                    }
                                    Err(err) => {
                                        renderer.render_error(&format!(
                                            "failed switching permission mode: {err}"
                                        ));
                                    }
                                }
                            }
                            Some(PermissionAction::ShowRules) => {
                                self.render_permission_rules_and_audit(
                                    &renderer,
                                    header.permission_mode,
                                    &session_id,
                                )
                                .await;
                            }
                            Some(PermissionAction::ClearSession) => {
                                match self.clear_session_permission_rules(&session_id).await {
                                    Ok(true) => renderer.render_info(&format!(
                                        "cleared session permission rules for `{session_id}`"
                                    )),
                                    Ok(false) => renderer.render_info(&format!(
                                        "no active session permission rules for `{session_id}`"
                                    )),
                                    Err(err) => renderer.render_error(&format!(
                                        "failed clearing session rules: {err}"
                                    )),
                                }
                            }
                            None => {}
                        }
                    }
                    SlashCommand::SwitchMode(mode) => {
                        let resolved =
                            resolve_ui_mode(mode, self.io.is_tty(), false, self.config.json_output);
                        renderer.set_mode(resolved);
                        header.mode = resolved;
                        renderer.render_banner(&header);
                    }
                    SlashCommand::Clear => {
                        renderer.clear_screen(&header);
                    }
                    SlashCommand::Image { path, prompt } => {
                        let path_clone = path.clone();
                        let loaded = run_blocking_io(self.lifecycle_cancel.clone(), move |_| {
                            elfin_tools::load_image_from_path(
                                std::path::Path::new(&path_clone),
                                2 * 1024 * 1024,
                            )
                            .map_err(|e| e.to_string())
                        })
                        .await;
                        match loaded {
                            Ok(Ok(img)) => {
                                let mut req = RunRequest::user_text(&session_id, prompt);
                                req.input.push(UserContent::Image(img));
                                req.read_only_mode = self.config.read_only;
                                let _ = run_cancellable_by_sigint(
                                    &interactive_cancel,
                                    &mut sigint_rx,
                                    |turn_cancel| {
                                        self.run_interactive_turn(
                                            &renderer,
                                            &current_model,
                                            req,
                                            &mut header,
                                            &mut view.reply,
                                            Some(turn_cancel),
                                        )
                                    },
                                )
                                .await;
                            }
                            Ok(Err(err)) => renderer.render_error(&format!("image error: {err}")),
                            Err(err) => renderer.render_error(&format!("image error: {err:?}")),
                        }
                    }
                    SlashCommand::Unknown(raw) => {
                        renderer.render_error(&format!("unknown command `{raw}` (try /help)"));
                    }
                }
                continue;
            }

            let user_prompt = if view.pending.is_empty() {
                trimmed.to_string()
            } else {
                let prefix = std::mem::take(&mut view.pending).join("\n\n");
                format!("[Local shell output]\n{prefix}\n\n{trimmed}")
            };
            let mut req = RunRequest::user_text(&session_id, user_prompt);
            req.read_only_mode = self.config.read_only;
            req.provider_options.reasoning_effort = reasoning_effort;
            let (code, _) =
                run_cancellable_by_sigint(&interactive_cancel, &mut sigint_rx, |turn_cancel| {
                    self.run_interactive_turn(
                        &renderer,
                        &current_model,
                        req,
                        &mut header,
                        &mut view.reply,
                        Some(turn_cancel),
                    )
                })
                .await;
            last_exit_code = code;
        }
        last_exit_code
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
