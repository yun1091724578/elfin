//! Interactive slash-command handlers, shared REPL state, and local quick-shell attachment
//! formatting extracted from `interactive.rs` to keep the REPL loop concise and modular.

use super::core::{engine_error_message, CliService};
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
        renderer.reset_session_display();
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
    pub(super) workspace_files_rx: Option<tokio::sync::oneshot::Receiver<Vec<String>>>,
    pub(super) active_settings: crate::settings::CliSettings,
    pub(super) runtime_api_key: Option<String>,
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
            SlashCommand::Help if state.renderer.mode() == ResolvedUiMode::Tui => {
                self.io.write_out(crate::ui_text::quick_help());
                self.io.flush();
            }
            SlashCommand::Diff(index) => state.renderer.show_review(index),
            SlashCommand::Undo => state.renderer.draft_undo(),
            SlashCommand::Stats => {
                state.renderer.render_stats(&state.header);
            }
            SlashCommand::Help | SlashCommand::HelpAll => {
                if state.renderer.mode() != ResolvedUiMode::Json {
                    self.io.write_out(&format!("{}\n", help_text()));
                    self.io.flush();
                }
            }
            SlashCommand::Exit => return SlashOutcome::Exit,
            SlashCommand::Sessions => {
                if self.io.is_tty() && state.renderer.mode() != ResolvedUiMode::Json {
                    self.handle_resume_slash_command(None, state).await;
                } else {
                    match self
                        .engine
                        .list_sessions_with(self.engine_call_opts())
                        .await
                    {
                        Ok(response) => {
                            state
                                .renderer
                                .render_info(&crate::session_ux::format_session_table(
                                    &response,
                                    &state.session_id,
                                    elfin_ir::now_ms(),
                                ))
                        }
                        Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                    }
                }
            }
            SlashCommand::Resume(opt_id) => {
                self.handle_resume_slash_command(opt_id, state).await;
            }
            SlashCommand::New(opt_name) => {
                let id = opt_name.unwrap_or_else(crate::session_ux::generate_fresh_session_id);
                match self
                    .engine
                    .list_sessions_with(self.engine_call_opts())
                    .await
                {
                    Ok(list) if !list.session_ids.contains(&id) && id != state.session_id => {
                        let notice = crate::ui_text::tr(
                            &format!("new session -> `{id}` (fresh context)"),
                            &format!("已新建会话 {id}"),
                        )
                        .to_owned();
                        self.transition_session_view(state, id, &notice, false)
                            .await;
                    }
                    Ok(_) => state
                        .renderer
                        .render_error(&format!("session `{id}` already exists")),
                    Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                }
            }
            SlashCommand::Switch(None) => {
                self.handle_resume_slash_command(None, state).await;
            }
            SlashCommand::Switch(Some(target_id)) => {
                if let Err(err) = self.validate_session_target(&target_id, false).await {
                    state.renderer.render_error(&err);
                } else {
                    let notice = format!("switched session -> `{target_id}`");
                    self.transition_session_view(state, target_id, &notice, true)
                        .await;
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
                let result = if let Some(ctrl) = &self.access_controller {
                    ctrl.toggle_shell().await
                } else if state.header.read_only {
                    Err("shell tool cannot be enabled in --read-only mode".into())
                } else if let Some(toggle) = &self.shell_toggle {
                    toggle().await
                } else {
                    Err("shell toggle requires a workspace tools@1 plugin".into())
                };
                match result {
                    Ok(enabled) => state.renderer.render_info(&format!(
                        "shell tool {}",
                        if enabled { "enabled" } else { "disabled" }
                    )),
                    Err(e) => state.renderer.render_error(&e),
                }
            }
            SlashCommand::Reasoning(None) => {
                let label = state
                    .active_settings
                    .reasoning
                    .map(|r| r.as_str())
                    .unwrap_or("default");
                state
                    .renderer
                    .render_info(&format!("reasoning effort: {label}"));
            }
            SlashCommand::Reasoning(Some(raw)) => match parse_reasoning_level(&raw) {
                Ok(next) => {
                    state.active_settings.reasoning = next;
                    state.active_settings.sync_active_profile();
                    let label = next.map(|r| r.as_str()).unwrap_or("default");
                    let mut saved_note = "";
                    if let Some(path) = self.config.settings_path.as_deref() {
                        let p = path.to_string();
                        let snapshot = state.active_settings.clone();
                        match run_blocking_io(CancelToken::new(), move |_| {
                            crate::settings::save_settings_sync(std::path::Path::new(&p), &snapshot)
                        })
                        .await
                        {
                            Ok(Ok(())) => saved_note = " (saved)",
                            Ok(Err(e)) => state
                                .renderer
                                .render_error(&format!("failed saving reasoning setting: {e}")),
                            Err(e) => state
                                .renderer
                                .render_error(&format!("failed saving reasoning setting: {e:?}")),
                        }
                    }
                    state
                        .renderer
                        .render_info(&format!("reasoning effort -> {label}{saved_note}"));
                }
                Err(e) => state.renderer.render_error(&e),
            },
            SlashCommand::Fork(opt_target) => {
                let target_id = opt_target.unwrap_or_else(|| {
                    crate::session_ux::generate_fork_session_id(&state.session_id)
                });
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
                        let notice = format!(
                            "forked `{}` -> `{target_id}` (version={}, messages={})",
                            state.session_id, rep.version, rep.message_count
                        );
                        self.transition_session_view(state, target_id, &notice, true)
                            .await;
                    }
                    Err(err) => state.renderer.render_error(&engine_error_message(&err)),
                }
            }
            SlashCommand::Delete(del_id) => {
                if del_id == state.session_id && !self.reset_session_access(state, None).await {
                    return SlashOutcome::Continue;
                }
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
                                if state.renderer.mode() == ResolvedUiMode::Tui {
                                    state.renderer.clear_screen(&state.header);
                                }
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
            SlashCommand::Web(action) => {
                self.handle_web_slash_command(action, state).await;
            }
            SlashCommand::Hooks(action) => {
                self.handle_hooks_slash_command(action, state).await;
            }
            SlashCommand::Skills(action) => {
                self.handle_skills_slash_command(action, state).await;
            }
            SlashCommand::Skill { name, prompt } => {
                self.handle_skill_invoke_slash_command(name, prompt, state)
                    .await;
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
                if raw.starts_with("usage:") {
                    state.renderer.render_error(&raw);
                } else {
                    state
                        .renderer
                        .render_error(&format!("unknown command `{raw}` (try /help)"));
                }
            }
        }
        SlashOutcome::Continue
    }

    async fn handle_hooks_slash_command(
        &self,
        action: Option<String>,
        state: &mut InteractiveState,
    ) {
        let Some(ref client) = self.hooks_client else {
            state
                .renderer
                .render_info("hooks@1 is not mounted (started with --no-hooks)");
            return;
        };
        let opts = self.engine_call_opts();
        match action.as_deref() {
            None | Some("status") => match client.clone().with_options(opts).status().await {
                Ok(status) => {
                    let mut lines = Vec::new();
                    lines.push(format!(
                        "hooks: {} ({} rule(s))",
                        if status.enabled {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        status.rules.len()
                    ));
                    if let Some(f) = status.user_file {
                        lines.push(format!("  user: {f}"));
                    }
                    if let Some(f) = status.project_file {
                        let trust = if status.project_trusted {
                            "trusted"
                        } else {
                            "untrusted — run `/hooks trust`"
                        };
                        let short = status
                            .project_sha256
                            .as_deref()
                            .map(elfin_ir::short_sha_prefix)
                            .unwrap_or("-");
                        lines.push(format!("  project: {f} [{trust}, sha256={short}]"));
                    }
                    for r in status.rules {
                        let scope = match r.scope {
                            elfin_ir::HookScope::User => "user",
                            elfin_ir::HookScope::Project => "project",
                        };
                        let trust_tag = if r.trusted { "" } else { " [untrusted]" };
                        let mut env_notes = Vec::new();
                        if r.inherit_all_env {
                            env_notes.push("inherit_all_env=true".to_string());
                        }
                        if !r.env_keys.is_empty() {
                            env_notes.push(format!("env=[{}]", r.env_keys.join(",")));
                        }
                        let env_suffix = if env_notes.is_empty() {
                            String::new()
                        } else {
                            format!(", {}", env_notes.join(", "))
                        };
                        let matcher = r.matcher.as_deref().unwrap_or("*");
                        lines.push(format!(
                            "  - [{} / {scope}] {} (matcher={matcher}, {:?}, {}ms{env_suffix}){trust_tag}: {}",
                            r.event.display_name(),
                            r.id,
                            r.failure_policy,
                            r.timeout_ms,
                            r.command_preview
                        ));
                    }
                    for w in status.warnings {
                        lines.push(format!("  warning: {w}"));
                    }
                    state.renderer.render_info(&lines.join("\n"));
                }
                Err(err) => state
                    .renderer
                    .render_error(&format!("hooks@1::status failed: {err}")),
            },
            Some("trust") => match client.clone().with_options(opts).trust_project().await {
                Ok(res) => state.renderer.render_info(&res.message),
                Err(err) => state
                    .renderer
                    .render_error(&format!("hooks@1::trust_project failed: {err}")),
            },
            Some("revoke") => match client.clone().with_options(opts).revoke_project().await {
                Ok(res) => state.renderer.render_info(&res.message),
                Err(err) => state
                    .renderer
                    .render_error(&format!("hooks@1::revoke_project failed: {err}")),
            },
            Some(other) => state.renderer.render_error(&format!(
                "usage: /hooks [status|trust|revoke] (got `{other}`)"
            )),
        }
    }

    async fn handle_skills_slash_command(
        &self,
        action: Option<String>,
        state: &mut InteractiveState,
    ) {
        let Some(ref client) = self.skills_client else {
            state
                .renderer
                .render_info("skills@1 is not mounted (started with --no-skills / --no-tools)");
            return;
        };
        match crate::skills::run_skills_slash_action(
            client,
            self.engine_call_opts(),
            action.as_deref(),
        )
        .await
        {
            Ok(text) => state.renderer.render_info(&text),
            Err(err) => state.renderer.render_error(&err),
        }
    }

    async fn handle_skill_invoke_slash_command(
        &self,
        name: String,
        prompt: String,
        state: &mut InteractiveState,
    ) {
        let Some(ref client) = self.skills_client else {
            state
                .renderer
                .render_info("skills@1 is not mounted (started with --no-skills / --no-tools)");
            return;
        };
        let report = match client
            .clone()
            .with_options(self.engine_call_opts())
            .status()
            .await
        {
            Ok(rep) => rep,
            Err(err) => {
                state
                    .renderer
                    .render_error(&format!("skills@1::status failed: {err}"));
                return;
            }
        };
        let skill_id = match crate::skills::resolve_explicit_skill_target(&report, &name) {
            Ok(id) => id,
            Err(msg) => {
                state.renderer.render_error(&msg);
                return;
            }
        };
        let mut req = RunRequest::user_text(
            &state.session_id,
            crate::skills::build_explicit_skill_prompt(&skill_id, &prompt),
        );
        req.read_only_mode = state.header.read_only;
        elfin_ir::ReasoningSetting::apply_to(
            state.active_settings.reasoning,
            &mut req.provider_options,
        );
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

    async fn handle_web_slash_command(&self, action: Option<String>, state: &mut InteractiveState) {
        match action.as_deref() {
            None | Some("status") => {
                let Some(ref client) = self.web_client else {
                    state
                        .renderer
                        .render_info("web tools are not mounted (started with --no-web / --no-tools or degraded on invalid config)");
                    return;
                };
                match client.capabilities_with(self.engine_call_opts()).await {
                    Ok(caps) => state
                        .renderer
                        .render_info(&crate::web::format_web_capabilities(&caps)),
                    Err(err) => state
                        .renderer
                        .render_error(&format!("web@1::capabilities failed: {err}")),
                }
            }
            Some(act @ ("on" | "off" | "search" | "fetch")) => {
                let Some(ref toggle) = self.web_toggle else {
                    state
                        .renderer
                        .render_error("web tools cannot be toggled (web@1 plugin is not mounted)");
                    return;
                };
                match toggle(act.to_string()).await {
                    Ok(summary) => state.renderer.render_info(&summary),
                    Err(err) => state.renderer.render_error(&err),
                }
            }
            Some(other) => state.renderer.render_error(&format!(
                "unknown /web option `{other}` (usage: /web [status|on|off|search|fetch])"
            )),
        }
    }

    async fn handle_resume_slash_command(
        &self,
        opt_id: Option<String>,
        state: &mut InteractiveState,
    ) {
        let outcome = match opt_id {
            Some(id) => super::quick_actions::SessionPickOutcome::Existing(id),
            None => {
                if state.renderer.mode() == ResolvedUiMode::Json {
                    state.renderer.render_error(
                        "/resume selector requires interactive mode (use /resume <id> with --json)",
                    );
                    return;
                }
                match self.pick_session_interactive(&state.session_id).await {
                    Ok(sel) => sel,
                    Err(e) => {
                        state.renderer.render_error(&e);
                        return;
                    }
                }
            }
        };
        match outcome {
            super::quick_actions::SessionPickOutcome::Existing(target_id) => {
                if let Err(err) = self.validate_session_target(&target_id, true).await {
                    state.renderer.render_error(&err);
                    return;
                }
                let notice = crate::ui_text::tr(
                    &format!("resumed session -> `{target_id}`"),
                    "已恢复会话，输入 /stats 查看会话 ID。",
                )
                .to_owned();
                self.transition_session_view(state, target_id, &notice, true)
                    .await;
            }
            super::quick_actions::SessionPickOutcome::NewFresh => {
                let id = crate::session_ux::generate_fresh_session_id();
                let notice = crate::ui_text::tr(
                    &format!("new session -> `{id}` (fresh context)"),
                    &format!("已新建会话 {id}"),
                )
                .to_owned();
                self.transition_session_view(state, id, &notice, false)
                    .await;
            }
            super::quick_actions::SessionPickOutcome::Cancelled => {}
        }
    }

    async fn reset_session_access(&self, state: &mut InteractiveState, next: Option<&str>) -> bool {
        let Some(ctrl) = &self.access_controller else {
            return true;
        };
        let changed = match next {
            Some(id) => ctrl.enter_session(id).await.map(|_guard| ctrl.snapshot()),
            None => ctrl.reset_session().await,
        };
        match changed {
            Ok(snap) => {
                state.header.read_only = snap.read_only;
                state.header.sandbox_status = snap.sandbox_status;
                state.header.permission_mode = Some(snap.permission_mode);
                true
            }
            Err(err) => {
                state
                    .renderer
                    .render_error(&format!("could not restore project access: {err}"));
                false
            }
        }
    }

    async fn transition_session_view(
        &self,
        state: &mut InteractiveState,
        target_id: String,
        notice: &str,
        show_recap: bool,
    ) {
        if !self.reset_session_access(state, Some(&target_id)).await {
            return;
        }
        state.session_id = target_id;
        state
            .view
            .reset(&mut state.header, &state.renderer, &state.session_id);
        if state.renderer.mode() == ResolvedUiMode::Tui {
            state.renderer.clear_screen(&state.header);
        }
        state.renderer.render_info(notice);
        if show_recap {
            self.render_session_recap(&state.session_id, &state.renderer)
                .await;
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
        use super::quick_actions::ModelPickOutcome;
        let outcome = match opt_model {
            Some(arg) => {
                if state.active_settings.profiles.contains_key(&arg) {
                    ModelPickOutcome::SwitchProfile(arg)
                } else {
                    ModelPickOutcome::SwitchModel(arg)
                }
            }
            None => {
                if state.renderer.mode() == ResolvedUiMode::Json {
                    state.renderer.render_error(
                        "/model selector requires interactive mode (use /model <id> with --json)",
                    );
                    return;
                }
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
                        return;
                    }
                    Err(e) => {
                        state.renderer.render_error(&e);
                        return;
                    }
                }
            }
        };

        let mut next = state.active_settings.clone();
        let (clear_runtime_key, label) = match outcome {
            ModelPickOutcome::Cancelled => return,
            ModelPickOutcome::SwitchProfile(name) => {
                if let Err(e) = next.apply_profile(&name) {
                    state.renderer.render_error(&e);
                    return;
                }
                (true, format!("profile `{name}`"))
            }
            ModelPickOutcome::SwitchModel(id) => {
                next.model = Some(id);
                next.sync_active_profile();
                (false, String::new())
            }
            ModelPickOutcome::AddProfile => {
                let (wiz_res, interrupted) = run_cancellable_by_sigint(
                    &state.interactive_cancel,
                    &mut state.sigint_rx,
                    |action_cancel| self.run_add_profile_wizard(&mut next, action_cancel),
                )
                .await;
                match wiz_res {
                    Ok(Some(name)) => (true, format!("profile `{name}`")),
                    Ok(None) => return,
                    Err(_) if interrupted && !state.interactive_cancel.is_cancelled() => {
                        state.renderer.render_info("profile creation cancelled");
                        return;
                    }
                    Err(e) => {
                        state.renderer.render_error(&e);
                        return;
                    }
                }
            }
        };

        let next_rk = if clear_runtime_key {
            None
        } else {
            state.runtime_api_key.as_deref()
        };
        match self
            .apply_and_persist_settings(
                &state.active_settings,
                &next,
                state.runtime_api_key.as_deref(),
                next_rk,
                &mut state.current_model,
                &mut state.header,
            )
            .await
        {
            Ok(loc) => {
                state.active_settings = next;
                if clear_runtime_key {
                    state.runtime_api_key = None;
                }
                if label.is_empty() {
                    state
                        .renderer
                        .render_info(&format!("switched model to `{}`", state.current_model));
                } else {
                    state.renderer.render_info(&format!(
                        "switched to {label} (model=`{}`, saved to {loc})",
                        state.current_model
                    ));
                }
            }
            Err(e) => state.renderer.render_error(&e),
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
                req.read_only_mode = state.header.read_only;
                elfin_ir::ReasoningSetting::apply_to(
                    state.active_settings.reasoning,
                    &mut req.provider_options,
                );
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
