use crate::commands::{
    help_text, parse_slash_command, SettingsCommand, SlashCommand, SLASH_COMMAND_CATALOG,
};
use crate::config::{
    resolve_ui_mode, validate_api_name, CliPluginConfig, ProviderPreset, ResolvedUiMode,
};
use crate::editor::{
    append_history_sync, default_history_path, load_history_sync, scan_workspace_files_sync,
    should_record_history, PromptOutcome,
};
use crate::io::TerminalIo;
use crate::render::{HeaderState, Renderer, TurnStats};
use crate::settings::{
    build_live_provider_config, load_settings_sync, redact_api_key, save_settings_sync, CliSettings,
};
use cordis::core::{CancelToken, Ctx, ResolveError};
use cordis_process::run_blocking_io;
use elfin_engine::{EngineService, RunRequest, RunStatus, UserContent};
use elfin_provider::ProviderService;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const CLI_SERVICE_KEY: &str = "cli@1";

#[derive(Debug, Clone)]
pub struct CliRunSummary {
    pub status: Option<RunStatus>,
    pub exit_code: u8,
    pub assistant_text: String,
    pub stats: TurnStats,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionMode {
    ApproveWrites,
    AutoApprove,
    ReadOnly,
}

impl PermissionMode {
    fn label(self) -> &'static str {
        match self {
            Self::ApproveWrites => "approve-writes",
            Self::AutoApprove => "auto-approve",
            Self::ReadOnly => "read-only",
        }
    }

    fn cycle(self) -> Self {
        match self {
            Self::ApproveWrites => Self::AutoApprove,
            Self::AutoApprove => Self::ReadOnly,
            Self::ReadOnly => Self::ApproveWrites,
        }
    }
}

pub struct CliService {
    engine: Arc<EngineService>,
    provider: Option<Arc<ProviderService>>,
    config: CliPluginConfig,
    io: Arc<dyn TerminalIo>,
    auto_approve: Arc<AtomicBool>,
}

impl CliService {
    pub fn new(
        engine: Arc<EngineService>,
        config: CliPluginConfig,
        io: Arc<dyn TerminalIo>,
    ) -> Self {
        Self::with_provider(engine, None, config, io)
    }

    pub fn with_provider(
        engine: Arc<EngineService>,
        provider: Option<Arc<ProviderService>>,
        config: CliPluginConfig,
        io: Arc<dyn TerminalIo>,
    ) -> Self {
        Self {
            engine,
            provider,
            config,
            io,
            auto_approve: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_auto_approve(mut self, flag: Arc<AtomicBool>) -> Self {
        self.auto_approve = flag;
        self
    }

    pub fn of(ctx: &Ctx) -> Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(CLI_SERVICE_KEY)
    }

    pub fn config(&self) -> &CliPluginConfig {
        &self.config
    }

    fn effective_color(&self, resolved_mode: ResolvedUiMode) -> bool {
        if resolved_mode == ResolvedUiMode::Json || !self.config.color {
            return false;
        }
        std::env::var_os("NO_COLOR")
            .map(|v| v.is_empty())
            .unwrap_or(true)
    }

    fn build_renderer(&self, has_prompts: bool) -> Renderer {
        let mode = resolve_ui_mode(
            self.config.mode,
            self.io.is_tty(),
            has_prompts,
            self.config.json_output,
        );
        let color = self.effective_color(mode);
        Renderer::new(
            Arc::clone(&self.io),
            mode,
            color,
            self.config.show_thinking,
            self.config.show_metrics,
        )
    }

    async fn run_with_renderer(
        &self,
        renderer: &Renderer,
        model: Option<&str>,
        mut req: RunRequest,
        cancel: Option<CancelToken>,
    ) -> CliRunSummary {
        if req.model.is_none() {
            req.model = model
                .map(str::to_string)
                .or_else(|| self.config.model.clone());
        }

        let effective_cancel = cancel.unwrap_or_default();
        let mut stream = match self
            .engine
            .run_stream(req, Some(effective_cancel.clone()))
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("{:?}: {}", err.kind, err.message);
                renderer.render_error(&msg);
                return CliRunSummary {
                    status: None,
                    exit_code: 1,
                    assistant_text: String::new(),
                    stats: TurnStats::default(),
                    error: Some(msg),
                };
            }
        };

        let mut turn_renderer = renderer.start_turn();
        if renderer.mode() != ResolvedUiMode::Json && self.io.is_tty() {
            struct StopFlagGuard(Arc<AtomicBool>);
            impl Drop for StopFlagGuard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let watch_stop = Arc::new(AtomicBool::new(false));
            let _stop_guard = StopFlagGuard(Arc::clone(&watch_stop));
            let stop_after = Arc::clone(&watch_stop);
            let stream_fut = async {
                while let Some(envelope) = stream.next().await {
                    turn_renderer.on_event(&envelope);
                }
                stop_after.store(true, Ordering::Release);
            };
            let watch_fut = self
                .io
                .watch_interrupt(effective_cancel.clone(), Arc::clone(&watch_stop));
            tokio::join!(stream_fut, watch_fut);
        } else {
            while let Some(envelope) = stream.next().await {
                turn_renderer.on_event(&envelope);
            }
        }
        let (assistant_text, stats, last_error) = turn_renderer.finish();

        match stream.result().await {
            Ok(res) => {
                let exit_code = match res.status {
                    RunStatus::Completed => 0,
                    RunStatus::Cancelled => 130,
                    RunStatus::Failed | RunStatus::BudgetExceeded => 1,
                };
                CliRunSummary {
                    status: Some(res.status),
                    exit_code,
                    assistant_text,
                    stats,
                    error: last_error,
                }
            }
            Err(err) => {
                let msg = format!("{:?}: {}", err.kind, err.message);
                renderer.render_error(&msg);
                CliRunSummary {
                    status: None,
                    exit_code: 1,
                    assistant_text,
                    stats,
                    error: Some(msg),
                }
            }
        }
    }

    pub async fn run_once(&self, req: RunRequest, cancel: Option<CancelToken>) -> CliRunSummary {
        let renderer = self.build_renderer(true);
        self.run_with_renderer(&renderer, self.config.model.as_deref(), req, cancel)
            .await
    }

    pub async fn run_scripted(&self, prompts: &[String], resume: bool) -> CliRunSummary {
        let renderer = self.build_renderer(true);
        let mut last = CliRunSummary {
            status: Some(RunStatus::Completed),
            exit_code: 0,
            assistant_text: String::new(),
            stats: TurnStats::default(),
            error: None,
        };

        if resume {
            if renderer.mode() == ResolvedUiMode::Cli {
                renderer.render_info(&format!("resuming session `{}`", self.config.session_id));
            }
            last = self
                .run_with_renderer(
                    &renderer,
                    self.config.model.as_deref(),
                    RunRequest::resume(&self.config.session_id),
                    None,
                )
                .await;
            if last.exit_code != 0 {
                return last;
            }
        }

        for prompt in prompts {
            if renderer.mode() != ResolvedUiMode::Json {
                self.io.write_out(&format!("user> {prompt}\n"));
                self.io.flush();
            }
            last = self
                .run_with_renderer(
                    &renderer,
                    self.config.model.as_deref(),
                    RunRequest::user_text(&self.config.session_id, prompt),
                    None,
                )
                .await;
            if last.exit_code != 0 {
                return last;
            }
        }
        last
    }

    async fn load_initial_settings(&self, current_model: &str) -> CliSettings {
        let mut settings = if let Some(path) = self.config.settings_path.as_deref() {
            let p = path.to_string();
            run_blocking_io(CancelToken::new(), move |_| {
                load_settings_sync(Path::new(&p))
            })
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
        } else {
            CliSettings::default()
        };
        if let Some(cli_provider) = self.config.provider.as_deref() {
            let provider_mismatch = settings
                .provider
                .as_deref()
                .is_some_and(|sp| !sp.eq_ignore_ascii_case(cli_provider));
            let base_url_mismatch = self.config.base_url.as_deref().is_some_and(|cu| {
                settings
                    .base_url
                    .as_deref()
                    .is_some_and(|su| su.trim() != cu.trim())
            });
            if provider_mismatch || base_url_mismatch {
                settings = CliSettings::default();
            }
            settings.provider = Some(cli_provider.to_string());
        }
        if let Some(cli_api) = &self.config.api {
            settings.api = Some(cli_api.clone());
        }
        if let Some(cli_url) = &self.config.base_url {
            settings.base_url = Some(cli_url.clone());
        }
        if let Some(cli_env) = &self.config.api_key_env {
            settings.api_key_env = Some(cli_env.clone());
        }
        if current_model != "default" {
            settings.model = Some(current_model.to_string());
        }
        settings
    }

    fn settings_have_key(&self, settings: &CliSettings) -> bool {
        if let Some(raw) = settings
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            if let Some(var) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
                return std::env::var(var)
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
            }
            return true;
        }
        if let Some(env_var) = settings
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return std::env::var(env_var)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
        }
        let preset = settings
            .provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok())
            .unwrap_or(ProviderPreset::DeepSeek);
        std::env::var(preset.default_api_key_env())
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    }

    async fn apply_and_persist_settings(
        &self,
        next: &CliSettings,
        current_model: &mut String,
        header: &mut HeaderState,
    ) -> Result<String, String> {
        let preset = match next
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => ProviderPreset::parse(raw)?,
            None => ProviderPreset::DeepSeek,
        };
        let provider_name = preset.name();
        let mut existing_aliases: Vec<String> = Vec::new();
        if let Some(provider) = &self.provider {
            existing_aliases = provider
                .list_models()
                .into_iter()
                .filter(|(_, m)| m.provider == provider_name)
                .map(|(alias, _)| alias)
                .collect();
        }
        if *current_model != "default" && !existing_aliases.iter().any(|a| a == current_model) {
            existing_aliases.push(current_model.clone());
        }

        let provider_cfg = build_live_provider_config(next, &existing_aliases)?;
        let effective_model = provider_cfg
            .default_model
            .clone()
            .unwrap_or_else(|| preset.default_model().to_string());

        if let Some(provider) = &self.provider {
            provider
                .apply_config(&provider_cfg)
                .map_err(|e| e.to_string())?;
        }

        *current_model = effective_model.clone();
        header.model = effective_model;

        if let Some(path) = self.config.settings_path.as_deref() {
            let p = path.to_string();
            let cloned = next.clone();
            match run_blocking_io(CancelToken::new(), move |_| {
                save_settings_sync(Path::new(&p), &cloned)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(format!("save settings failed: {e:?}")),
            }
        }

        let loc = self.config.settings_path.as_deref().unwrap_or("in-memory");
        Ok(loc.to_string())
    }

    fn format_settings_summary(&self, settings: &CliSettings) -> String {
        let preset = settings
            .provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok())
            .unwrap_or(ProviderPreset::DeepSeek);
        let api = settings
            .api
            .as_deref()
            .unwrap_or_else(|| preset.default_api());
        let base_url = settings
            .base_url
            .as_deref()
            .unwrap_or_else(|| preset.default_base_url());
        let model = settings
            .model
            .as_deref()
            .unwrap_or_else(|| preset.default_model());
        let key_desc = if let Some(env_var) = settings
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let set = std::env::var(env_var)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            format!("${{{env_var}}} ({})", if set { "set" } else { "unset" })
        } else if let Some(raw) = settings
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            redact_api_key(raw)
        } else {
            let env_var = preset.default_api_key_env();
            let set = std::env::var(env_var)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            format!(
                "(unset; env {env_var}={})",
                if set { "set" } else { "unset" }
            )
        };
        let path = self
            .config
            .settings_path
            .as_deref()
            .unwrap_or("(in-memory)");
        format!(
            "settings ({path}):\n  provider: {}\n  api:      {api}\n  base_url: {base_url}\n  api_key:  {key_desc}\n  model:    {model}\n\n\
            Usage (changes apply immediately and save to settings.json):\n  \
            /settings setup                  Interactive wizard (base_url, api_key, model)\n  \
            /settings base_url <url>         Set API base URL\n  \
            /settings api_key <key>          Set API key (or ${{ENV_VAR}})\n  \
            /settings model <id>             Set default model\n  \
            /settings provider <name>        deepseek | openai | anthropic\n  \
            /settings api <wire>             openai-completions | openai-responses | anthropic-messages\n  \
            /settings clear_key              Clear saved api_key",
            preset.name()
        )
    }

    async fn prompt_setting_field(
        &self,
        label: &str,
        current_display: &str,
    ) -> Result<Option<String>, String> {
        self.io
            .write_out(&format!("  {label} [{current_display}]: "));
        self.io.flush();
        match self.io.read_line(self.engine.lifecycle_token()).await? {
            Some(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(trimmed.to_string()))
                }
            }
            None => Err("input closed".to_string()),
        }
    }

    async fn run_interactive_turn(
        &self,
        renderer: &Renderer,
        current_model: &str,
        req: RunRequest,
        header: &mut HeaderState,
    ) -> u8 {
        let summary = self
            .run_with_renderer(renderer, Some(current_model), req, None)
            .await;
        header.total_turns += summary.stats.turns;
        header.total_in += summary.stats.input_tokens;
        header.total_out += summary.stats.output_tokens;
        header.total_cache_read += summary.stats.cache_read_tokens;
        summary.exit_code
    }

    pub async fn run_interactive(&self, resume: bool) -> u8 {
        let mut renderer = self.build_renderer(false);
        let mut session_id = self.config.session_id.clone();
        let mut current_model = self
            .config
            .model
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let mut header = HeaderState {
            model: current_model.clone(),
            session_id: session_id.clone(),
            mode: renderer.mode(),
            workspace: self.config.workspace_label.clone(),
            isolated_tools: self.config.isolated_tools,
            read_only: self.config.read_only,
            total_turns: 0,
            total_in: 0,
            total_out: 0,
            total_cache_read: 0,
        };

        let mut perm_mode = if self.config.read_only {
            PermissionMode::ReadOnly
        } else if self.auto_approve.load(Ordering::Acquire) {
            PermissionMode::AutoApprove
        } else {
            PermissionMode::ApproveWrites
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
        renderer.render_banner(&header);
        if self.provider.is_some() && !self.settings_have_key(&active_settings) {
            renderer.render_info(
                "No API key configured. Run `/settings setup` or `/settings api_key <key>` (persisted to settings.json).",
            );
        }

        if resume {
            renderer.render_info(&format!("resuming session `{session_id}`"));
            let mut req = RunRequest::resume(&session_id);
            req.read_only_mode = perm_mode == PermissionMode::ReadOnly;
            self.run_interactive_turn(&renderer, &current_model, req, &mut header)
                .await;
        }

        let mut last_exit_code = 0u8;
        loop {
            let prefix = renderer.prompt_prefix(&session_id);
            let mode_hint = format!(
                "mode: {}  |  Shift+Tab: switch  |  Shift+Enter: newline  |  Tab: complete",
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
                    self.engine.lifecycle_token(),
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
                    if self.config.read_only {
                        renderer.render_info("mode locked to `read-only` by --read-only");
                    } else {
                        perm_mode = perm_mode.cycle();
                        self.auto_approve
                            .store(perm_mode == PermissionMode::AutoApprove, Ordering::Release);
                        header.read_only = perm_mode == PermissionMode::ReadOnly;
                        renderer.render_info(&format!("permission mode -> {}", perm_mode.label()));
                    }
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
                    SlashCommand::Reset => match self.engine.reset_session(&session_id).await {
                        Ok(()) => {
                            header.total_turns = 0;
                            header.total_in = 0;
                            header.total_out = 0;
                            header.total_cache_read = 0;
                            renderer.render_info("session reset");
                        }
                        Err(err) => {
                            renderer.render_error(&format!("{:?}: {}", err.kind, err.message))
                        }
                    },
                    SlashCommand::Sessions => match self.engine.list_sessions().await {
                        Ok(ids) => renderer.render_info(&format!("sessions: {ids:?}")),
                        Err(err) => {
                            renderer.render_error(&format!("{:?}: {}", err.kind, err.message))
                        }
                    },
                    SlashCommand::Fork(target_id) => {
                        match self
                            .engine
                            .fork_session(&session_id, &target_id, None)
                            .await
                        {
                            Ok(rep) => {
                                renderer.render_info(&format!(
                                    "forked `{session_id}` -> `{target_id}` (version={}, messages={})",
                                    rep.version, rep.message_count
                                ));
                                session_id = target_id;
                                header.session_id = session_id.clone();
                            }
                            Err(err) => {
                                renderer.render_error(&format!("{:?}: {}", err.kind, err.message))
                            }
                        }
                    }
                    SlashCommand::Delete(del_id) => {
                        match self.engine.delete_session(&del_id).await {
                            Ok(deleted) => renderer
                                .render_info(&format!("delete `{del_id}`: deleted={deleted}")),
                            Err(err) => {
                                renderer.render_error(&format!("{:?}: {}", err.kind, err.message))
                            }
                        }
                    }
                    SlashCommand::Model(next_model) => {
                        let mut next = active_settings.clone();
                        next.model = Some(next_model.clone());
                        match self
                            .apply_and_persist_settings(&next, &mut current_model, &mut header)
                            .await
                        {
                            Ok(_) => {
                                active_settings = next;
                                renderer
                                    .render_info(&format!("switched model to `{current_model}`"));
                            }
                            Err(e) => renderer.render_error(&e),
                        }
                    }
                    SlashCommand::Settings(cmd) => match cmd {
                        SettingsCommand::Menu => {
                            let mut changed = false;
                            loop {
                                let preset = active_settings
                                    .provider
                                    .as_deref()
                                    .and_then(|p| ProviderPreset::parse(p).ok())
                                    .unwrap_or(ProviderPreset::DeepSeek);
                                let cur_url = active_settings
                                    .base_url
                                    .as_deref()
                                    .unwrap_or_else(|| preset.default_base_url());
                                let cur_key = active_settings
                                    .api_key
                                    .as_deref()
                                    .map(redact_api_key)
                                    .or_else(|| {
                                        active_settings
                                            .api_key_env
                                            .as_deref()
                                            .map(|v| format!("${{{v}}}"))
                                    })
                                    .unwrap_or_else(|| "(not set)".to_string());
                                let cur_model = active_settings
                                    .model
                                    .as_deref()
                                    .unwrap_or_else(|| preset.default_model());
                                let cur_api = active_settings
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
                                        self.engine.lifecycle_token(),
                                    )
                                    .await
                                {
                                    Ok(Some(idx)) => {
                                        changed = true;
                                        let mut next = active_settings.clone();
                                        let prompt_res: Result<bool, String> = match idx {
                                            0 => match self
                                                .prompt_setting_field("base_url", cur_url)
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
                                                        next.provider = Some(p.name().to_string());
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
                                                Ok(true)
                                            }
                                            _ => Ok(false),
                                        };
                                        match prompt_res {
                                            Ok(true) => {
                                                match self
                                                    .apply_and_persist_settings(
                                                        &next,
                                                        &mut current_model,
                                                        &mut header,
                                                    )
                                                    .await
                                                {
                                                    Ok(loc) => {
                                                        active_settings = next;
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
                                                self.format_settings_summary(&active_settings)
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
                            self.io.write_out(&format!(
                                "{}\n",
                                self.format_settings_summary(&active_settings)
                            ));
                            self.io.flush();
                        }
                        SettingsCommand::Setup => {
                            let preset = active_settings
                                .provider
                                .as_deref()
                                .and_then(|p| ProviderPreset::parse(p).ok())
                                .unwrap_or(ProviderPreset::DeepSeek);
                            let cur_url = active_settings
                                .base_url
                                .as_deref()
                                .unwrap_or_else(|| preset.default_base_url());
                            let cur_key = active_settings
                                .api_key
                                .as_deref()
                                .map(redact_api_key)
                                .or_else(|| {
                                    active_settings
                                        .api_key_env
                                        .as_deref()
                                        .map(|v| format!("${{{v}}}"))
                                })
                                .unwrap_or_else(|| "(not set)".to_string());
                            let cur_model = active_settings
                                .model
                                .as_deref()
                                .unwrap_or_else(|| preset.default_model());

                            let mut next = active_settings.clone();
                            self.io.write_out(
                                "Configure settings (press Enter to keep current value):\n",
                            );
                            self.io.flush();
                            let url_res = self.prompt_setting_field("base_url", cur_url).await;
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
                                    match self
                                        .apply_and_persist_settings(
                                            &next,
                                            &mut current_model,
                                            &mut header,
                                        )
                                        .await
                                    {
                                        Ok(loc) => {
                                            active_settings = next;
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
                                .apply_and_persist_settings(&next, &mut current_model, &mut header)
                                .await
                            {
                                Ok(loc) => {
                                    active_settings = next;
                                    renderer
                                        .render_info(&format!("base_url={url} (saved to {loc})"));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                        SettingsCommand::SetApiKey(key) => {
                            let mut next = active_settings.clone();
                            next.api_key = Some(key.clone());
                            next.api_key_env = None;
                            match self
                                .apply_and_persist_settings(&next, &mut current_model, &mut header)
                                .await
                            {
                                Ok(loc) => {
                                    active_settings = next;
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
                                .apply_and_persist_settings(&next, &mut current_model, &mut header)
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
                                    let prev_preset = active_settings
                                        .provider
                                        .as_deref()
                                        .and_then(|p| ProviderPreset::parse(p).ok());
                                    next.provider = Some(preset.name().to_string());
                                    if prev_preset != Some(preset) {
                                        next.api = Some(preset.default_api().to_string());
                                        next.base_url = Some(preset.default_base_url().to_string());
                                        next.model = Some(preset.default_model().to_string());
                                        next.api_key = None;
                                        next.api_key_env = None;
                                    } else {
                                        if next.base_url.is_none() {
                                            next.base_url =
                                                Some(preset.default_base_url().to_string());
                                        }
                                        if next.model.is_none() {
                                            next.model = Some(preset.default_model().to_string());
                                        }
                                    }
                                    match self
                                        .apply_and_persist_settings(
                                            &next,
                                            &mut current_model,
                                            &mut header,
                                        )
                                        .await
                                    {
                                        Ok(loc) => {
                                            active_settings = next;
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
                                        &next,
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
                                .apply_and_persist_settings(&next, &mut current_model, &mut header)
                                .await
                            {
                                Ok(loc) => {
                                    active_settings = next;
                                    renderer.render_info(&format!(
                                        "cleared saved api_key (saved to {loc})"
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
                        }
                    },
                    SlashCommand::ToggleThinking => {
                        let next = !renderer.show_thinking();
                        renderer.set_show_thinking(next);
                        renderer.render_info(&format!(
                            "thinking output {}",
                            if next { "enabled" } else { "hidden" }
                        ));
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
                        let loaded = run_blocking_io(self.engine.lifecycle_token(), move |_| {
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
                                req.read_only_mode = perm_mode == PermissionMode::ReadOnly;
                                self.run_interactive_turn(
                                    &renderer,
                                    &current_model,
                                    req,
                                    &mut header,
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

            let mut req = RunRequest::user_text(&session_id, trimmed);
            req.read_only_mode = perm_mode == PermissionMode::ReadOnly;
            last_exit_code = self
                .run_interactive_turn(&renderer, &current_model, req, &mut header)
                .await;
        }
        last_exit_code
    }
}
