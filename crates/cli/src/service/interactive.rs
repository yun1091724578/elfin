use super::core::{CliService, PermissionMode, SessionResumeState};
use super::slash_flow::{
    run_cancellable_by_sigint, ConversationView, InteractiveState, SlashOutcome,
};
use crate::commands::{parse_slash_command, SLASH_COMMAND_CATALOG};
use crate::config::ResolvedUiMode;
use crate::editor::{
    append_history_sync, default_history_path, load_history_sync,
    scan_workspace_files_with_deny_cancellable, should_record_history, PromptOutcome,
};
use crate::render::{HeaderState, Renderer};
use corin::core::{run_blocking_io, CancelToken};
use elfin_engine::RunRequest;

enum PromptLoopStep {
    Line(String),
    Continue,
    Eof,
    Abort(u8),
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
        sigint_rx: Option<tokio::sync::watch::Receiver<u64>>,
    ) -> u8 {
        let mut state = match self.init_interactive_state(cancel, sigint_rx).await {
            Ok(state) => state,
            Err(exit_code) => return exit_code,
        };
        self.io
            .set_workspace_file_index(Some(state.workspace_file_index.clone()));
        self.refresh_workspace_files(&mut state).await;
        if resume {
            self.handle_initial_resume(&mut state).await;
        }

        let mut last_exit_code = 0u8;
        loop {
            let line = match self.read_next_prompt_line(&mut state).await {
                PromptLoopStep::Line(line) => line,
                PromptLoopStep::Continue => continue,
                PromptLoopStep::Eof => break,
                PromptLoopStep::Abort(code) => {
                    last_exit_code = code;
                    break;
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.record_prompt_history(&mut state, trimmed).await;

            if let Some(cmd) = parse_slash_command(trimmed) {
                match self.dispatch_slash_command(cmd, &mut state).await {
                    SlashOutcome::Continue => continue,
                    SlashOutcome::Exit => break,
                }
            }
            last_exit_code = self.submit_user_prompt(trimmed, &mut state).await;
        }
        if let Some(token) = state.workspace_scan_cancel.take() {
            token.cancel();
        }
        self.io.set_workspace_file_index(None);
        last_exit_code
    }

    async fn refresh_workspace_files(&self, state: &mut InteractiveState) {
        let Some(ws) = self.config.workspace_label.clone() else {
            return;
        };
        if let Some(token) = state.workspace_scan_cancel.take() {
            token.cancel();
        }
        let scan = CancelToken::new();
        state.workspace_scan_cancel = Some(scan.clone());
        let index = state.workspace_file_index.clone();
        let epoch = index.begin_scan();
        let parent = state.interactive_cancel.clone();
        let deny = self
            .access_controller
            .as_ref()
            .map(|ctrl| ctrl.workspace_deny_paths())
            .unwrap_or_default();
        let task = move |scope: CancelToken| async move {
            let token = CancelToken::link_all([&scope, &parent, &scan]);
            let result = run_blocking_io(token.clone(), move |cancel| {
                scan_workspace_files_with_deny_cancellable(
                    std::path::Path::new(&ws),
                    8000,
                    &deny,
                    cancel,
                )
            })
            .await;
            if let Ok(files) = result {
                if !token.is_cancelled() {
                    index.publish_if_current(epoch, files);
                }
            }
        };
        if let Some(ctx) = &self.plugin_ctx {
            let _ = ctx.spawn_scoped(task);
        } else {
            // Standalone callers have no Fiber to own a detached scan.
            task(self.lifecycle_cancel.clone()).await;
        }
    }

    async fn init_interactive_state(
        &self,
        cancel: CancelToken,
        sigint_rx: Option<tokio::sync::watch::Receiver<u64>>,
    ) -> Result<InteractiveState, u8> {
        let interactive_cancel = CancelToken::link_all([&self.lifecycle_cancel, &cancel]);
        let renderer = self.build_renderer(false).with_access_gate(
            self.access_controller
                .as_ref()
                .map(|ctrl| ctrl.gate.clone()),
        );
        if renderer.mode() == ResolvedUiMode::Tui {
            let _ = run_blocking_io(interactive_cancel.clone(), |_| {
                crate::ui_text::initialize();
            })
            .await;
        }
        let mut session_id = match self.initial_session_id().await {
            Ok(id) => id,
            Err(err) => {
                renderer.render_error(&err);
                return Err(1);
            }
        };
        let mut picked_existing = false;
        if self.config.resume_picker
            && self.io.is_tty()
            && renderer.mode() != crate::config::ResolvedUiMode::Json
        {
            match self.pick_session_interactive(&session_id).await {
                Ok(super::quick_actions::SessionPickOutcome::Existing(chosen)) => {
                    session_id = chosen;
                    picked_existing = true;
                }
                Ok(super::quick_actions::SessionPickOutcome::NewFresh) => {
                    session_id = crate::session_ux::generate_fresh_session_id();
                }
                Ok(super::quick_actions::SessionPickOutcome::Cancelled) => {
                    session_id = crate::session_ux::generate_fresh_session_id();
                }
                Err(err) => {
                    renderer.render_info(&format!("{err}; starting fresh session"));
                    session_id = crate::session_ux::generate_fresh_session_id();
                }
            }
        }
        let live_access = if let Some(ctrl) = &self.access_controller {
            if let Err(err) = ctrl.enter_session(&session_id).await {
                renderer.render_error(&err);
                return Err(1);
            }
            Some(ctrl.snapshot())
        } else {
            None
        };
        let current_model = self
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
        let header = HeaderState {
            model: current_model.clone(),
            session_id: session_id.clone(),
            mode: renderer.mode(),
            workspace: self.config.workspace_label.clone(),
            isolated_tools: self.config.isolated_tools,
            read_only: live_access
                .as_ref()
                .map(|s| s.read_only)
                .unwrap_or(self.config.read_only),
            permission_mode: perm_mode,
            sandbox_status: live_access
                .map(|s| s.sandbox_status)
                .unwrap_or_else(|| self.config.sandbox_status.clone()),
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
        let history_fut = async {
            if let Some(hp) = history_path.clone() {
                run_blocking_io(CancelToken::new(), move |_| load_history_sync(&hp))
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        };
        let settings_fut = self.load_initial_settings(&current_model);
        let (history, active_settings) = tokio::join!(history_fut, settings_fut);

        let runtime_api_key = self.runtime_api_key.clone();
        let mut view = ConversationView::default();
        renderer.render_banner(&header);
        if self.config.continue_latest && !picked_existing {
            renderer.render_info(crate::ui_text::tr(
                &format!("continued latest session -> `{session_id}`"),
                "已继续上次会话。",
            ));
            view.reply = self
                .render_session_recap(&session_id, &renderer)
                .await
                .unwrap_or_default();
        } else if picked_existing {
            renderer.render_info(crate::ui_text::tr(
                &format!("resumed session -> `{session_id}`"),
                "已恢复会话。",
            ));
            view.reply = self
                .render_session_recap(&session_id, &renderer)
                .await
                .unwrap_or_default();
        }
        let effective = Self::effective_settings(&active_settings, runtime_api_key.as_deref());
        if let Some(warning) = Self::credential_warning(&effective) {
            renderer.render_info(&warning);
        } else if self.provider_client.is_some() && !self.settings_have_key(&effective) {
            if renderer.mode() == ResolvedUiMode::Tui {
                renderer.render_info(crate::ui_text::tr(
                    "No API key. Run /settings setup to connect.",
                    "还没配置密钥，输入 /settings setup 开始。",
                ));
            } else {
                renderer.render_info("No API key configured. Run `/settings setup` or `/settings api_key <key>` (persisted to settings.json).");
            }
        } else if renderer.mode() == ResolvedUiMode::Tui
            && !picked_existing
            && crossterm::terminal::size().is_ok_and(|(_, h)| h >= 29)
            && header.total_turns == 0
        {
            renderer.render_info(crate::ui_text::tr(
                "Try asking what this project does.",
                "试试问我「这个项目怎么运行？」",
            ));
        }

        Ok(InteractiveState {
            renderer,
            session_id,
            current_model,
            permission_error,
            header,
            history_path,
            history,
            workspace_file_index: Default::default(),
            workspace_scan_cancel: None,
            connection_detached: self.config.connection_overridden_by_cli
                && active_settings.active_profile.is_none(),
            active_settings,
            runtime_api_key,
            view,
            interactive_cancel,
            sigint_rx,
        })
    }

    async fn handle_initial_resume(&self, state: &mut InteractiveState) {
        match self.inspect_session_resume_state(&state.session_id).await {
            Ok((SessionResumeState::NeedsResume { .. }, _)) => {
                state
                    .renderer
                    .render_info(&format!("resuming session `{}`", state.session_id));
                let mut req = RunRequest::resume(&state.session_id);
                req.read_only_mode = state.header.read_only;
                elfin_ir::ReasoningSetting::apply_to(
                    state.active_settings.reasoning,
                    &mut req.provider_options,
                );
                self.run_interactive_turn(state, req).await;
            }
            Ok((SessionResumeState::Settled { message_count }, messages)) => {
                state.renderer.render_info(crate::ui_text::tr(
                    &format!(
                        "resumed session `{}` ({message_count} messages; ready for next turn)",
                        state.session_id
                    ),
                    &format!("已恢复会话，共 {message_count} 条消息。"),
                ));
                state.view.reply =
                    Self::recap_messages(&state.renderer, &messages, !self.config.resume_picker)
                        .unwrap_or_default();
            }
            Ok((SessionResumeState::Empty, _)) => {
                state.renderer.render_info(&format!(
                    "session `{}` is empty; ready for input",
                    state.session_id
                ));
            }
            Err(err) => state.renderer.render_error(&err),
        }
    }

    async fn read_next_prompt_line(&self, state: &mut InteractiveState) -> PromptLoopStep {
        if state.interactive_cancel.is_cancelled() {
            return PromptLoopStep::Abort(130);
        }
        // Coalesce all mutations from one turn, including non-zero shell exits.
        if state.renderer.take_workspace_mutated() {
            self.refresh_workspace_files(state).await;
        }
        let (_, workspace_files) = state.workspace_file_index.snapshot();
        if let Some(ctrl) = self.access_controller.as_ref() {
            match ctrl.checked_snapshot().await {
                Ok(snap) => {
                    state.header.permission_mode = Some(snap.permission_mode);
                    state.header.sandbox_status = snap.sandbox_status;
                    state.header.read_only = snap.read_only;
                }
                Err(err) => {
                    state.renderer.render_error(&err);
                    return PromptLoopStep::Abort(1);
                }
            }
        } else {
            state.header.permission_mode = self
                .permission_snapshot(&state.renderer, &mut state.permission_error)
                .await;
        }
        let access_label = elfin_ir::AccessProfile::from_posture(
            state.header.read_only,
            state.header.sandbox_status.mode,
            state.header.permission_mode.unwrap_or_default(),
        )
        .label();
        let perm_label = state
            .header
            .permission_mode
            .map_or("unknown", |mode| mode.label());
        state.renderer.update_status_posture(
            &state.current_model,
            state.active_settings.reasoning,
            access_label,
            perm_label,
        );
        let prefix = state.renderer.prompt_prefix(&state.session_id);
        let term_cols = crossterm::terminal::size()
            .map(|(w, _)| usize::from(w).saturating_sub(3).max(20))
            .unwrap_or(96);
        let status_line = state.renderer.format_status_line(term_cols);
        let mode_hint = match crate::status_line::format_idle_shortcut_hint(term_cols) {
            Some(hints) => format!("{status_line}\n{hints}"),
            None => status_line,
        };
        let (prompt_res, prompt_interrupted) = run_cancellable_by_sigint(
            &state.interactive_cancel,
            &mut state.sigint_rx,
            |prompt_cancel| {
                self.io.read_prompt(
                    &prefix,
                    &mode_hint,
                    &state.history,
                    SLASH_COMMAND_CATALOG,
                    &workspace_files,
                    prompt_cancel,
                )
            },
        )
        .await;
        let outcome = match prompt_res {
            Ok(o) => o,
            Err(err) => {
                if state.interactive_cancel.is_cancelled() {
                    return PromptLoopStep::Abort(130);
                }
                if prompt_interrupted {
                    PromptOutcome::Interrupt
                } else {
                    state.renderer.render_error(&err);
                    return PromptLoopStep::Abort(1);
                }
            }
        };
        match outcome {
            PromptOutcome::Submit(line) => PromptLoopStep::Line(line),
            PromptOutcome::CyclePermissionMode => {
                match self.cycle_permission_mode_rpc().await {
                    Ok(next_mode) => {
                        state.header.permission_mode = Some(next_mode);
                        state.renderer.render_info(&format!(
                            "permission mode -> {} ({})",
                            next_mode.label(),
                            next_mode.description()
                        ));
                    }
                    Err(err) => {
                        state
                            .renderer
                            .render_error(&format!("failed switching permission mode: {err}"));
                    }
                }
                PromptLoopStep::Continue
            }
            PromptOutcome::OpenFoldInspector => {
                self.handle_expand_command(&state.renderer, None).await;
                PromptLoopStep::Continue
            }
            PromptOutcome::Interrupt => {
                state.renderer.render_info("Ctrl+D or /exit to quit");
                PromptLoopStep::Continue
            }
            PromptOutcome::Eof => PromptLoopStep::Eof,
        }
    }

    async fn record_prompt_history(&self, state: &mut InteractiveState, trimmed: &str) {
        if should_record_history(trimmed) {
            let redacted = elfin_ir::redact_secrets_in_text(trimmed);
            if state.history.last().map(String::as_str) != Some(redacted.as_str()) {
                state.history.push(redacted);
                if state.history.len() > crate::editor::MAX_HISTORY_ENTRIES {
                    let drop_n = state.history.len() - crate::editor::MAX_HISTORY_ENTRIES;
                    state.history.drain(..drop_n);
                }
            }
        }
        if let Some(hp) = state.history_path.clone() {
            let entry = trimmed.to_string();
            let _ = run_blocking_io(CancelToken::new(), move |_| {
                append_history_sync(&hp, &entry);
            })
            .await;
        }
    }

    async fn submit_user_prompt(&self, trimmed: &str, state: &mut InteractiveState) -> u8 {
        if Self::blocked_by_credential(state) {
            return 1;
        }
        if state.renderer.mode() == ResolvedUiMode::Tui && self.provider_client.is_some() {
            let settings = &state.active_settings;
            let preset = settings
                .provider
                .as_deref()
                .and_then(|name| crate::config::ProviderPreset::parse(name).ok())
                .unwrap_or_default();
            // Local compatible endpoints may intentionally run without a key.
            if state.current_model == preset.default_model()
                && matches!(preset, crate::config::ProviderPreset::DeepSeek)
                && settings
                    .base_url
                    .as_deref()
                    .is_none_or(|url| url == preset.default_base_url())
                && !self.settings_have_key(&Self::effective_settings(
                    settings,
                    state.runtime_api_key.as_deref(),
                ))
            {
                state.renderer.render_info(crate::ui_text::tr(
                    "No DeepSeek key. Run /settings setup before sending.",
                    "尚未发送。请先用 /settings setup 配置 DeepSeek 密钥。",
                ));
                return 1;
            }
        }
        let user_prompt = if state.view.pending.is_empty() {
            trimmed.to_string()
        } else {
            let prefix = std::mem::take(&mut state.view.pending).join("\n\n");
            format!("[Local shell output]\n{prefix}\n\n{trimmed}")
        };
        let mut req = RunRequest::user_text(&state.session_id, user_prompt);
        req.read_only_mode = state.header.read_only;
        let access_label = elfin_ir::AccessProfile::from_posture(
            state.header.read_only,
            state.header.sandbox_status.mode,
            state.header.permission_mode.unwrap_or_default(),
        )
        .label();
        let perm_label = state
            .header
            .permission_mode
            .map_or("unknown", |mode| mode.label());
        state.renderer.update_status_posture(
            &state.current_model,
            state.active_settings.reasoning,
            access_label,
            perm_label,
        );
        elfin_ir::ReasoningSetting::apply_to(
            state.active_settings.reasoning,
            &mut req.provider_options,
        );
        self.run_interactive_turn(state, req).await
    }
}
