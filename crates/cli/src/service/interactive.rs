use super::core::{CliService, PermissionMode, SessionResumeState};
use super::slash_flow::{
    run_cancellable_by_sigint, ConversationView, InteractiveState, SlashOutcome,
};
use crate::commands::{parse_slash_command, SLASH_COMMAND_CATALOG};
use crate::editor::{
    append_history_sync, default_history_path, load_history_sync, scan_workspace_files_sync,
    should_record_history, PromptOutcome,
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
        if resume {
            self.handle_initial_resume(&mut state).await;
        }

        let mut last_exit_code = 0u8;
        loop {
            let line = match self.read_next_prompt_line(&mut state).await {
                PromptLoopStep::Line(line) => line,
                PromptLoopStep::Continue => continue,
                PromptLoopStep::Eof => break,
                PromptLoopStep::Abort(code) => return code,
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
        last_exit_code
    }

    async fn init_interactive_state(
        &self,
        cancel: CancelToken,
        sigint_rx: Option<tokio::sync::watch::Receiver<u64>>,
    ) -> Result<InteractiveState, u8> {
        let interactive_cancel = CancelToken::link_all([&self.lifecycle_cancel, &cancel]);
        let renderer = self.build_renderer(false);
        let session_id = match self.initial_session_id().await {
            Ok(id) => id,
            Err(err) => {
                renderer.render_error(&err);
                return Err(1);
            }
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
        let history = if let Some(hp) = history_path.clone() {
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

        let active_settings = self.load_initial_settings(&current_model).await;
        let runtime_api_key = self.runtime_api_key.clone();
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

        Ok(InteractiveState {
            renderer,
            session_id,
            current_model,
            permission_error,
            header,
            history_path,
            history,
            workspace_files,
            active_settings,
            runtime_api_key,
            reasoning_effort: None,
            view: ConversationView::default(),
            interactive_cancel,
            sigint_rx,
        })
    }

    async fn handle_initial_resume(&self, state: &mut InteractiveState) {
        match self.inspect_session_resume_state(&state.session_id).await {
            Ok(SessionResumeState::NeedsResume { .. }) => {
                state
                    .renderer
                    .render_info(&format!("resuming session `{}`", state.session_id));
                let mut req = RunRequest::resume(&state.session_id);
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
            Ok(SessionResumeState::Settled { message_count }) => {
                state.renderer.render_info(&format!(
                    "resumed session `{}` ({message_count} messages; ready for next turn)",
                    state.session_id
                ));
            }
            Ok(SessionResumeState::Empty) => {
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
        state.header.permission_mode = self
            .permission_snapshot(&state.renderer, &mut state.permission_error)
            .await;
        let prefix = state.renderer.prompt_prefix(&state.session_id);
        let mode_hint = format!(
            "perm: {}  |  Shift+Tab: switch  |  /permissions  |  Shift+Enter: newline  |  Tab: complete",
            state
                .header
                .permission_mode
                .map_or("unknown", |mode| mode.label())
        );
        let (prompt_res, prompt_interrupted) = run_cancellable_by_sigint(
            &state.interactive_cancel,
            &mut state.sigint_rx,
            |prompt_cancel| {
                self.io.read_prompt(
                    &prefix,
                    &mode_hint,
                    &state.history,
                    SLASH_COMMAND_CATALOG,
                    &state.workspace_files,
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
            state
                .history
                .push(elfin_ir::redact_secrets_in_text(trimmed));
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
        let user_prompt = if state.view.pending.is_empty() {
            trimmed.to_string()
        } else {
            let prefix = std::mem::take(&mut state.view.pending).join("\n\n");
            format!("[Local shell output]\n{prefix}\n\n{trimmed}")
        };
        let mut req = RunRequest::user_text(&state.session_id, user_prompt);
        req.read_only_mode = self.config.read_only;
        req.provider_options.reasoning_effort = state.reasoning_effort;
        let (code, _) = run_cancellable_by_sigint(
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
        code
    }
}
