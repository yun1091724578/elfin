use super::core::{engine_error_message, CliService, PermissionMode};
use crate::commands::{
    help_text, parse_reasoning_level, parse_slash_command, SettingsCommand, SlashCommand,
    SLASH_COMMAND_CATALOG,
};
use crate::config::{resolve_ui_mode, validate_api_name, ProviderPreset, ResolvedUiMode};
use crate::editor::{
    append_history_sync, default_history_path, load_history_sync, scan_workspace_files_sync,
    should_record_history, PromptOutcome,
};
use crate::render::{HeaderState, Renderer};
use crate::settings::{redact_api_key, switch_settings_provider};
use corin::core::{run_blocking_io, CancelToken};
use elfin_engine::{RunRequest, UserContent};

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

impl CliService {
    async fn run_interactive_turn(
        &self,
        renderer: &Renderer,
        current_model: &str,
        req: RunRequest,
        header: &mut HeaderState,
        last_assistant_reply: &mut String,
    ) -> u8 {
        let summary = self
            .run_with_renderer(renderer, Some(current_model), req, None)
            .await;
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
        let mut renderer = self.build_renderer(false);
        let mut session_id = self.config.session_id.clone();
        if self.config.continue_latest {
            if let Some(latest) = self.resolve_latest_session_id().await {
                session_id = latest;
            }
        }
        let mut current_model = self
            .config
            .model
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let mut perm_mode = self.current_permission_mode().await;
        let mut header = HeaderState {
            model: current_model.clone(),
            session_id: session_id.clone(),
            mode: renderer.mode(),
            workspace: self.config.workspace_label.clone(),
            isolated_tools: self.config.isolated_tools,
            read_only: self.config.read_only,
            permission_mode: perm_mode,
            total_turns: 0,
            total_in: 0,
            total_out: 0,
            total_cache_read: 0,
        };
        let history_path = self
            .config
            .settings_path
            .as_ref()
            .map(|_| default_history_path());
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
            renderer.render_info(&format!("resuming session `{session_id}`"));
            let mut req = RunRequest::resume(&session_id);
            req.read_only_mode = self.config.read_only;
            self.run_interactive_turn(&renderer, &current_model, req, &mut header, &mut view.reply)
                .await;
            perm_mode = self.current_permission_mode().await;
            header.permission_mode = perm_mode;
        }

        let mut last_exit_code = 0u8;
        loop {
            perm_mode = self.current_permission_mode().await;
            header.permission_mode = perm_mode;
            let prefix = renderer.prompt_prefix(&session_id);
            let mode_hint = format!(
                "perm: {}  |  Shift+Tab: switch  |  /permissions  |  Shift+Enter: newline  |  Tab: complete",
                perm_mode.label()
            );
            let outcome = match self
                .io
                .read_prompt(
                    &prefix,
                    &mode_hint,
                    &history,
                    SLASH_COMMAND_CATALOG,
                    &workspace_files,
                    self.lifecycle_cancel.clone(),
                )
                .await
            {
                Ok(o) => o,
                Err(err) => {
                    renderer.render_error(&err);
                    return 1;
                }
            };
            let line = match outcome {
                PromptOutcome::Submit(l) => l,
                PromptOutcome::CyclePermissionMode => {
                    match self.cycle_permission_mode_rpc().await {
                        Ok(next_mode) => {
                            perm_mode = next_mode;
                            header.permission_mode = perm_mode;
                            renderer.render_info(&format!(
                                "permission mode -> {} ({})",
                                perm_mode.label(),
                                perm_mode.description()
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
                history.push(trimmed.to_string());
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
                    SlashCommand::Reset => match self
                        .engine
                        .reset_session_with(
                            elfin_ir::SessionRequest {
                                session_id: session_id.clone(),
                            },
                            self.engine_call_opts(),
                        )
                        .await
                    {
                        Ok(_) => {
                            view.reset(&mut header, &renderer, &session_id);
                            renderer.render_info("session reset");
                        }
                        Err(err) => renderer.render_error(&engine_error_message(&err)),
                    },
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
                        if let Some(toggle) = &self.shell_toggle {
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
                                if response.deleted && del_id == session_id {
                                    view.reset(&mut header, &renderer, &session_id);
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
                            match self.copy_to_clipboard(view.reply.clone()).await {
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
                    } => match self.run_local_quick_shell(cmd.clone()).await {
                        Ok((code, output)) => {
                            let body = if output.trim().is_empty() {
                                format!("$ {cmd}\n(exit {code}, no output)")
                            } else {
                                format!("$ {cmd}\n{output}\n(exit {code})")
                            };
                            if renderer.mode() != ResolvedUiMode::Json {
                                self.io.write_out(&format!("{body}\n"));
                                self.io.flush();
                            }
                            if inject_context {
                                view.pending.push(body);
                                renderer.render_info(
                                    "attached command output to next prompt (use `!!cmd` for local-only)",
                                );
                            }
                        }
                        Err(e) => renderer.render_error(&e),
                    },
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
                                    match self
                                        .pick_model_interactive(&current_model, &active_settings)
                                        .await
                                    {
                                        Ok(sel) => sel,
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
                    SlashCommand::Settings(cmd) => match cmd {
                        SettingsCommand::Menu => {
                            if renderer.mode() == ResolvedUiMode::Json {
                                renderer.render_error(
                                    "/settings menu requires interactive mode (unavailable with --json)",
                                );
                                continue;
                            }
                            let mut changed = false;
                            loop {
                                let display_settings = Self::effective_settings(
                                    &active_settings,
                                    runtime_api_key.as_deref(),
                                );
                                let preset = display_settings
                                    .provider
                                    .as_deref()
                                    .and_then(|p| ProviderPreset::parse(p).ok())
                                    .unwrap_or(ProviderPreset::DeepSeek);
                                let cur_url = elfin_ir::redact_url(
                                    display_settings
                                        .base_url
                                        .as_deref()
                                        .unwrap_or_else(|| preset.default_base_url()),
                                );
                                let cur_key = display_settings
                                    .api_key
                                    .as_deref()
                                    .map(redact_api_key)
                                    .or_else(|| {
                                        display_settings
                                            .api_key_env
                                            .as_deref()
                                            .map(|v| format!("${{{v}}}"))
                                    })
                                    .unwrap_or_else(|| "(not set)".to_string());
                                let cur_model = display_settings
                                    .model
                                    .as_deref()
                                    .unwrap_or_else(|| preset.default_model());
                                let cur_api = display_settings
                                    .api
                                    .as_deref()
                                    .unwrap_or_else(|| preset.default_api());
                                let items = vec![
                                    format!("base_url : {cur_url}"),
                                    format!("api_key  : {cur_key}"),
                                    format!("model    : {cur_model}"),
                                    format!("provider : {}", preset.name()),
                                    format!("api      : {cur_api}"),
                                    "clear_key".to_string(),
                                ];
                                match self
                                    .io
                                    .select_menu(
                                        "Elfin Settings",
                                        &items,
                                        self.lifecycle_cancel.clone(),
                                    )
                                    .await
                                {
                                    Ok(Some(idx)) => {
                                        changed = true;
                                        let mut next = active_settings.clone();
                                        let mut clears_runtime_key = false;
                                        let prompt_res: Result<bool, String> = match idx {
                                            0 => match self
                                                .prompt_setting_field("base_url", &cur_url)
                                                .await
                                            {
                                                Ok(Some(v)) => {
                                                    next.base_url = Some(v);
                                                    Ok(true)
                                                }
                                                Ok(None) => Ok(false),
                                                Err(e) => Err(e),
                                            },
                                            1 => match self
                                                .prompt_setting_field("api_key", &cur_key)
                                                .await
                                            {
                                                Ok(Some(v)) => {
                                                    next.api_key = Some(v);
                                                    next.api_key_env = None;
                                                    clears_runtime_key = true;
                                                    Ok(true)
                                                }
                                                Ok(None) => Ok(false),
                                                Err(e) => Err(e),
                                            },
                                            2 => match self
                                                .prompt_setting_field("model", cur_model)
                                                .await
                                            {
                                                Ok(Some(v)) => {
                                                    next.model = Some(v);
                                                    Ok(true)
                                                }
                                                Ok(None) => Ok(false),
                                                Err(e) => Err(e),
                                            },
                                            3 => match self
                                                .prompt_setting_field("provider", preset.name())
                                                .await
                                            {
                                                Ok(Some(v)) => match ProviderPreset::parse(&v) {
                                                    Ok(p) => {
                                                        if switch_settings_provider(&mut next, p) {
                                                            clears_runtime_key = true;
                                                        }
                                                        Ok(true)
                                                    }
                                                    Err(e) => Err(e),
                                                },
                                                Ok(None) => Ok(false),
                                                Err(e) => Err(e),
                                            },
                                            4 => match self
                                                .prompt_setting_field("api", cur_api)
                                                .await
                                            {
                                                Ok(Some(v)) => match validate_api_name(&v) {
                                                    Ok(()) => {
                                                        next.api = Some(v);
                                                        Ok(true)
                                                    }
                                                    Err(e) => Err(e),
                                                },
                                                Ok(None) => Ok(false),
                                                Err(e) => Err(e),
                                            },
                                            5 => {
                                                next.api_key = None;
                                                next.api_key_env = None;
                                                clears_runtime_key = true;
                                                Ok(true)
                                            }
                                            _ => Ok(false),
                                        };
                                        match prompt_res {
                                            Ok(true) => {
                                                let next_rk = if clears_runtime_key {
                                                    None
                                                } else {
                                                    runtime_api_key.as_deref()
                                                };
                                                match self
                                                    .apply_and_persist_settings(
                                                        &active_settings,
                                                        &next,
                                                        runtime_api_key.as_deref(),
                                                        next_rk,
                                                        &mut current_model,
                                                        &mut header,
                                                    )
                                                    .await
                                                {
                                                    Ok(loc) => {
                                                        active_settings = next;
                                                        if clears_runtime_key {
                                                            runtime_api_key = None;
                                                        }
                                                        renderer.render_info(&format!(
                                                            "saved settings to {loc} (model={current_model})"
                                                        ));
                                                    }
                                                    Err(e) => renderer.render_error(&e),
                                                }
                                            }
                                            Ok(false) => {}
                                            Err(e) => renderer.render_error(&e),
                                        }
                                    }
                                    Ok(None) => {
                                        if !changed {
                                            self.io.write_out(&format!(
                                                "{}\n",
                                                self.format_settings_summary(&display_settings)
                                            ));
                                            self.io.flush();
                                        }
                                        break;
                                    }
                                    Err(e) => {
                                        renderer.render_error(&e);
                                        break;
                                    }
                                }
                            }
                        }
                        SettingsCommand::Show => {
                            let display_settings = Self::effective_settings(
                                &active_settings,
                                runtime_api_key.as_deref(),
                            );
                            if renderer.mode() == ResolvedUiMode::Json {
                                let (provider, api, base_url, api_key, model) =
                                    self.redacted_settings_fields(&display_settings);
                                let line = serde_json::json!({
                                    "type": "cli_settings",
                                    "provider": provider,
                                    "api": api,
                                    "base_url": base_url,
                                    "api_key": api_key,
                                    "model": model,
                                })
                                .to_string();
                                self.io.write_err(&format!("{line}\n"));
                                self.io.flush();
                            } else {
                                self.io.write_out(&format!(
                                    "{}\n",
                                    self.format_settings_summary(&display_settings)
                                ));
                                self.io.flush();
                            }
                        }
                        SettingsCommand::Setup => {
                            if renderer.mode() == ResolvedUiMode::Json {
                                renderer.render_error(
                                    "/settings setup requires interactive mode (unavailable with --json)",
                                );
                                continue;
                            }
                            let display_settings = Self::effective_settings(
                                &active_settings,
                                runtime_api_key.as_deref(),
                            );
                            let preset = display_settings
                                .provider
                                .as_deref()
                                .and_then(|p| ProviderPreset::parse(p).ok())
                                .unwrap_or(ProviderPreset::DeepSeek);
                            let cur_url = elfin_ir::redact_url(
                                display_settings
                                    .base_url
                                    .as_deref()
                                    .unwrap_or_else(|| preset.default_base_url()),
                            );
                            let cur_key = display_settings
                                .api_key
                                .as_deref()
                                .map(redact_api_key)
                                .or_else(|| {
                                    display_settings
                                        .api_key_env
                                        .as_deref()
                                        .map(|v| format!("${{{v}}}"))
                                })
                                .unwrap_or_else(|| "(not set)".to_string());
                            let cur_model = display_settings
                                .model
                                .as_deref()
                                .unwrap_or_else(|| preset.default_model());

                            let mut next = active_settings.clone();
                            let mut clears_runtime_key = false;
                            self.io.write_out(
                                "Configure settings (press Enter to keep current value):\n",
                            );
                            self.io.flush();
                            let url_res = self.prompt_setting_field("base_url", &cur_url).await;
                            let key_res = match url_res {
                                Ok(v) => {
                                    if let Some(u) = v {
                                        next.base_url = Some(u);
                                    }
                                    self.prompt_setting_field("api_key", &cur_key).await
                                }
                                Err(e) => Err(e),
                            };
                            let model_res = match key_res {
                                Ok(v) => {
                                    if let Some(k) = v {
                                        next.api_key = Some(k);
                                        next.api_key_env = None;
                                        clears_runtime_key = true;
                                    }
                                    self.prompt_setting_field("model", cur_model).await
                                }
                                Err(e) => Err(e),
                            };
                            match model_res {
                                Ok(v) => {
                                    if let Some(m) = v {
                                        next.model = Some(m);
                                    }
                                    let next_rk = if clears_runtime_key {
                                        None
                                    } else {
                                        runtime_api_key.as_deref()
                                    };
                                    match self
                                        .apply_and_persist_settings(
                                            &active_settings,
                                            &next,
                                            runtime_api_key.as_deref(),
                                            next_rk,
                                            &mut current_model,
                                            &mut header,
                                        )
                                        .await
                                    {
                                        Ok(loc) => {
                                            active_settings = next;
                                            if clears_runtime_key {
                                                runtime_api_key = None;
                                            }
                                            renderer.render_info(&format!(
                                                "updated settings ({loc}): model={current_model}"
                                            ));
                                        }
                                        Err(e) => renderer.render_error(&e),
                                    }
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                        SettingsCommand::SetBaseUrl(url) => {
                            let mut next = active_settings.clone();
                            next.base_url = Some(url.clone());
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
                                Ok(loc) => {
                                    active_settings = next;
                                    renderer.render_info(&format!(
                                        "base_url={} (saved to {loc})",
                                        elfin_ir::redact_url(&url)
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                        SettingsCommand::SetApiKey(key) => {
                            let mut next = active_settings.clone();
                            next.api_key = Some(key.clone());
                            next.api_key_env = None;
                            match self
                                .apply_and_persist_settings(
                                    &active_settings,
                                    &next,
                                    runtime_api_key.as_deref(),
                                    None,
                                    &mut current_model,
                                    &mut header,
                                )
                                .await
                            {
                                Ok(loc) => {
                                    active_settings = next;
                                    runtime_api_key = None;
                                    renderer.render_info(&format!(
                                        "api_key={} (saved to {loc})",
                                        redact_api_key(&key)
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                        SettingsCommand::SetModel(model) => {
                            let mut next = active_settings.clone();
                            next.model = Some(model.clone());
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
                                Ok(loc) => {
                                    active_settings = next;
                                    renderer.render_info(&format!(
                                        "model={current_model} (saved to {loc})"
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                        SettingsCommand::SetProvider(raw_provider) => {
                            match ProviderPreset::parse(&raw_provider) {
                                Ok(preset) => {
                                    let mut next = active_settings.clone();
                                    let changed_provider =
                                        switch_settings_provider(&mut next, preset);
                                    let next_rk = if changed_provider {
                                        None
                                    } else {
                                        runtime_api_key.as_deref()
                                    };
                                    match self
                                        .apply_and_persist_settings(
                                            &active_settings,
                                            &next,
                                            runtime_api_key.as_deref(),
                                            next_rk,
                                            &mut current_model,
                                            &mut header,
                                        )
                                        .await
                                    {
                                        Ok(loc) => {
                                            active_settings = next;
                                            if changed_provider {
                                                runtime_api_key = None;
                                            }
                                            renderer.render_info(&format!(
                                                "provider={} (saved to {loc})",
                                                preset.name()
                                            ));
                                        }
                                        Err(e) => renderer.render_error(&e),
                                    }
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                        SettingsCommand::SetApi(raw_api) => match validate_api_name(&raw_api) {
                            Ok(()) => {
                                let mut next = active_settings.clone();
                                next.api = Some(raw_api.clone());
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
                                    Ok(loc) => {
                                        active_settings = next;
                                        renderer.render_info(&format!(
                                            "api={raw_api} (saved to {loc})"
                                        ));
                                    }
                                    Err(e) => renderer.render_error(&e),
                                }
                            }
                            Err(e) => renderer.render_error(&e),
                        },
                        SettingsCommand::ClearApiKey => {
                            let mut next = active_settings.clone();
                            next.api_key = None;
                            next.api_key_env = None;
                            match self
                                .apply_and_persist_settings(
                                    &active_settings,
                                    &next,
                                    runtime_api_key.as_deref(),
                                    None,
                                    &mut current_model,
                                    &mut header,
                                )
                                .await
                            {
                                Ok(loc) => {
                                    active_settings = next;
                                    runtime_api_key = None;
                                    renderer.render_info(&format!(
                                        "cleared saved api_key (saved to {loc})"
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                    },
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
                        let selected = match target {
                            Some(raw) => match PermissionMode::parse_cli(&raw) {
                                Some(m) => Some(m),
                                None => {
                                    renderer.render_error(&format!(
                                        "unknown permission mode `{raw}` (use: auto | accept-edits | bypass)"
                                    ));
                                    None
                                }
                            },
                            None => {
                                let cur = self.current_permission_mode().await;
                                let items: Vec<String> = PermissionMode::ALL
                                    .into_iter()
                                    .map(|m| {
                                        let mark = if m == cur { " [active]" } else { "" };
                                        format!("{}{} — {}", m.label(), mark, m.description())
                                    })
                                    .collect();
                                match self
                                    .io
                                    .select_menu(
                                        "Permission Mode",
                                        &items,
                                        self.lifecycle_cancel.clone(),
                                    )
                                    .await
                                {
                                    Ok(Some(idx)) => PermissionMode::ALL.get(idx).copied(),
                                    Ok(None) => None,
                                    Err(e) => {
                                        renderer
                                            .render_error(&format!("permission picker error: {e}"));
                                        None
                                    }
                                }
                            }
                        };
                        if let Some(next_mode) = selected {
                            match self.set_permission_mode(next_mode).await {
                                Ok(applied) => {
                                    perm_mode = applied;
                                    header.permission_mode = perm_mode;
                                    renderer.render_info(&format!(
                                        "permission mode -> {} ({})",
                                        perm_mode.label(),
                                        perm_mode.description()
                                    ));
                                }
                                Err(err) => {
                                    renderer.render_error(&format!(
                                        "failed switching permission mode: {err}"
                                    ));
                                }
                            }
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
                                self.run_interactive_turn(
                                    &renderer,
                                    &current_model,
                                    req,
                                    &mut header,
                                    &mut view.reply,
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
            last_exit_code = self
                .run_interactive_turn(&renderer, &current_model, req, &mut header, &mut view.reply)
                .await;
        }
        last_exit_code
    }
}
