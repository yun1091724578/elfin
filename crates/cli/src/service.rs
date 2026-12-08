use crate::commands::{
    help_text, parse_reasoning_level, parse_slash_command, SettingsCommand, SlashCommand,
    SLASH_COMMAND_CATALOG,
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
    build_live_provider_config, load_settings_sync, redact_api_key, save_settings_sync,
    settings_match_target_scope, switch_settings_provider, CliSettings,
};
use cordis::core::run_blocking_io;
use cordis::core::{to_error_payload, AsyncStream, CallOptions, CancelToken, Ctx, ResolveError};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    AgentEventEnvelope, EngineErrorKind, RunRequest, RunResult, RunStatus, UserContent,
};
use elfin_provider::ProviderService;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const CLI_SERVICE_KEY: &str = "cli@1";

fn engine_error_message(err: &cordis::core::Error) -> String {
    let payload = to_error_payload(err.as_ref());
    let kind = payload
        .detail
        .get("kind")
        .cloned()
        .and_then(|value| serde_json::from_value::<EngineErrorKind>(value).ok());
    let message = payload
        .detail
        .get("message")
        .and_then(|value| value.as_str())
        .unwrap_or(&payload.error);
    match kind {
        Some(kind) => format!("{kind:?}: {message}"),
        None => format!("{}: {message}", payload.code),
    }
}

async fn consume_engine_stream(
    stream: &mut AsyncStream,
    mut on_event: impl FnMut(AgentEventEnvelope),
) -> Result<RunResult, String> {
    let mut terminal = None;
    loop {
        let value = match stream.next().await {
            Ok(Some(value)) => value,
            Ok(None) => break,
            Err(err) => return Err(engine_error_message(&err)),
        };
        let envelope = serde_json::from_value::<AgentEventEnvelope>(value)
            .map_err(|err| format!("Protocol: failed to decode engine agent event: {err}"))?;
        if let Some(result) = envelope.terminal_result() {
            if terminal.is_some() {
                return Err("Protocol: engine run stream emitted multiple terminal results".into());
            }
            terminal = Some(result.clone());
        }
        on_event(envelope);
    }
    terminal.ok_or_else(|| "Protocol: engine run stream closed without a terminal result".into())
}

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
    engine: EngineContractClient,
    lifecycle_cancel: CancelToken,
    provider: Option<Arc<ProviderService>>,
    tools: Option<Arc<elfin_tools::ToolsService>>,
    config: CliPluginConfig,
    io: Arc<dyn TerminalIo>,
    auto_approve: Arc<AtomicBool>,
    runtime_api_key: Option<String>,
}

impl CliService {
    pub fn new(
        engine: EngineContractClient,
        lifecycle_cancel: CancelToken,
        config: CliPluginConfig,
        io: Arc<dyn TerminalIo>,
    ) -> Self {
        Self::with_provider(engine, lifecycle_cancel, None, config, io)
    }

    pub fn with_provider(
        engine: EngineContractClient,
        lifecycle_cancel: CancelToken,
        provider: Option<Arc<ProviderService>>,
        config: CliPluginConfig,
        io: Arc<dyn TerminalIo>,
    ) -> Self {
        Self {
            engine,
            lifecycle_cancel,
            provider,
            tools: None,
            config,
            io,
            auto_approve: Arc::new(AtomicBool::new(false)),
            runtime_api_key: None,
        }
    }

    pub fn with_tools(mut self, tools: Option<Arc<elfin_tools::ToolsService>>) -> Self {
        self.tools = tools;
        self
    }

    pub fn with_auto_approve(mut self, flag: Arc<AtomicBool>) -> Self {
        self.auto_approve = flag;
        self
    }

    pub fn with_runtime_api_key(mut self, key: Option<String>) -> Self {
        self.runtime_api_key = key.filter(|k| !k.trim().is_empty());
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

    fn engine_call_opts(&self) -> CallOptions {
        CallOptions::new().with_cancel(self.lifecycle_cancel.clone())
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

        let effective_cancel = match cancel {
            Some(ext) => CancelToken::link_all([&self.lifecycle_cancel, &ext]),
            None => self.lifecycle_cancel.child(),
        };
        let mut stream = match self.engine.run_stream_with(
            req,
            CallOptions::new().with_cancel(effective_cancel.clone()),
        ) {
            Ok(stream) => stream,
            Err(err) => {
                let msg = engine_error_message(&err);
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
        let result = if renderer.mode() != ResolvedUiMode::Json && self.io.is_tty() {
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
                let result = consume_engine_stream(&mut stream, |envelope| {
                    turn_renderer.on_event(&envelope);
                })
                .await;
                stop_after.store(true, Ordering::Release);
                result
            };
            let watch_fut = self
                .io
                .watch_interrupt(effective_cancel.clone(), Arc::clone(&watch_stop));
            let (result, _) = tokio::join!(stream_fut, watch_fut);
            result
        } else {
            consume_engine_stream(&mut stream, |envelope| {
                turn_renderer.on_event(&envelope);
            })
            .await
        };
        let (assistant_text, stats, last_error) = turn_renderer.finish();

        match result {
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
            Err(msg) => {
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
        self.run_scripted_with_cancel(prompts, resume, CancelToken::new())
            .await
    }

    pub async fn run_scripted_with_cancel(
        &self,
        prompts: &[String],
        resume: bool,
        cancel: CancelToken,
    ) -> CliRunSummary {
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
                    Some(cancel.clone()),
                )
                .await;
            if last.exit_code != 0 {
                return last;
            }
        }

        for prompt in prompts {
            if cancel.is_cancelled() {
                break;
            }
            if renderer.mode() != ResolvedUiMode::Json {
                self.io.write_out(&format!("user> {prompt}\n"));
                self.io.flush();
            }
            last = self
                .run_with_renderer(
                    &renderer,
                    self.config.model.as_deref(),
                    RunRequest::user_text(&self.config.session_id, prompt),
                    Some(cancel.clone()),
                )
                .await;
            if last.exit_code != 0 {
                return last;
            }
        }
        last
    }

    fn effective_settings(persisted: &CliSettings, runtime_api_key: Option<&str>) -> CliSettings {
        let mut effective = persisted.clone();
        if let Some(key) = runtime_api_key.map(str::trim).filter(|k| !k.is_empty()) {
            effective.api_key = Some(key.to_string());
            effective.api_key_env = None;
        }
        effective
    }

    fn collect_provider_aliases(
        &self,
        settings: &CliSettings,
        current_model: &str,
    ) -> Result<(ProviderPreset, Vec<String>), String> {
        let preset = match settings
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
        if current_model != "default" && !existing_aliases.iter().any(|a| a == current_model) {
            existing_aliases.push(current_model.to_string());
        }
        Ok((preset, existing_aliases))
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
        let cli_preset = self
            .config
            .provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok());
        if !settings_match_target_scope(&settings, cli_preset, self.config.base_url.as_deref())
            .unwrap_or(false)
        {
            settings = CliSettings::default();
        }
        if let Some(cli_provider) = self.config.provider.as_deref() {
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
            settings.api_key = None;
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
        prev: &CliSettings,
        next: &CliSettings,
        prev_runtime_key: Option<&str>,
        next_runtime_key: Option<&str>,
        current_model: &mut String,
        header: &mut HeaderState,
    ) -> Result<String, String> {
        let prev_effective = Self::effective_settings(prev, prev_runtime_key);
        let next_effective = Self::effective_settings(next, next_runtime_key);
        let (_, prev_aliases) = self.collect_provider_aliases(&prev_effective, current_model)?;
        let (preset, next_aliases) =
            self.collect_provider_aliases(&next_effective, current_model)?;

        let prev_provider_cfg = build_live_provider_config(&prev_effective, &prev_aliases).ok();
        let provider_cfg = build_live_provider_config(&next_effective, &next_aliases)?;
        let effective_model = provider_cfg
            .default_model
            .clone()
            .unwrap_or_else(|| preset.default_model().to_string());

        if let Some(provider) = &self.provider {
            provider
                .apply_config(&provider_cfg)
                .map_err(|e| e.to_string())?;
        }

        if let Some(path) = self.config.settings_path.as_deref() {
            let p = path.to_string();
            let cloned = next.clone();
            let save_res = run_blocking_io(CancelToken::new(), move |_| {
                save_settings_sync(Path::new(&p), &cloned)
            })
            .await;
            let err_msg = match save_res {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(e) => Some(format!("save settings failed: {e:?}")),
            };
            if let Some(e) = err_msg {
                if let (Some(provider), Some(rollback_cfg)) =
                    (&self.provider, prev_provider_cfg.as_ref())
                {
                    let _ = provider.apply_config(rollback_cfg);
                }
                return Err(e);
            }
        }

        *current_model = effective_model.clone();
        header.model = effective_model;

        let loc = self.config.settings_path.as_deref().unwrap_or("in-memory");
        Ok(loc.to_string())
    }

    fn redacted_settings_fields(
        &self,
        settings: &CliSettings,
    ) -> (String, String, String, String, String) {
        let preset = settings
            .provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok())
            .unwrap_or(ProviderPreset::DeepSeek);
        let api = settings
            .api
            .as_deref()
            .unwrap_or_else(|| preset.default_api())
            .to_string();
        let base_url = elfin_ir::redact_url(
            settings
                .base_url
                .as_deref()
                .unwrap_or_else(|| preset.default_base_url()),
        );
        let model = settings
            .model
            .as_deref()
            .unwrap_or_else(|| preset.default_model())
            .to_string();
        let key_desc = if let Some(raw) = settings
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            redact_api_key(raw)
        } else if let Some(env_var) = settings
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let set = std::env::var(env_var)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            format!("${{{env_var}}} ({})", if set { "set" } else { "unset" })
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
        (preset.name().to_string(), api, base_url, key_desc, model)
    }

    fn format_settings_summary(&self, settings: &CliSettings) -> String {
        let (provider_name, api, base_url, key_desc, model) =
            self.redacted_settings_fields(settings);
        let path = self
            .config
            .settings_path
            .as_deref()
            .unwrap_or("(in-memory)");
        format!(
            "settings ({path}):\n  provider: {provider_name}\n  api:      {api}\n  base_url: {base_url}\n  api_key:  {key_desc}\n  model:    {model}\n\n\
            Usage (changes apply immediately and save to settings.json):\n  \
            /settings setup                  Interactive wizard (base_url, api_key, model)\n  \
            /settings base_url <url>         Set API base URL\n  \
            /settings api_key <key>          Set API key (or ${{ENV_VAR}})\n  \
            /settings model <id>             Set default model\n  \
            /settings provider <name>        deepseek | openai | anthropic\n  \
            /settings api <wire>             openai-completions | openai-responses | anthropic-messages\n  \
            /settings clear_key              Clear saved api_key"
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
        match self.io.read_line(self.lifecycle_cancel.clone()).await? {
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
        let mut runtime_api_key = self.runtime_api_key.clone();
        let mut reasoning_effort: Option<elfin_ir::ReasoningEffort> = None;
        renderer.render_banner(&header);
        if self.provider.is_some()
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
                            header.total_turns = 0;
                            header.total_in = 0;
                            header.total_out = 0;
                            header.total_cache_read = 0;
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
                    SlashCommand::Switch(target_id) => {
                        session_id = target_id;
                        header.session_id = session_id.clone();
                        header.total_turns = 0;
                        header.total_in = 0;
                        header.total_out = 0;
                        header.total_cache_read = 0;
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
                        if let Some(tools) = &self.tools {
                            let mut next = tools.config();
                            next.enable_shell = !next.enable_shell;
                            match tools.apply_config(next.clone()) {
                                Ok(()) => renderer.render_info(&format!(
                                    "shell tool {}",
                                    if next.enable_shell {
                                        "enabled"
                                    } else {
                                        "disabled"
                                    }
                                )),
                                Err(e) => renderer.render_error(&e.to_string()),
                            }
                        } else {
                            renderer.render_error("shell toggle requires local in-process tools@1");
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
                                header.session_id = session_id.clone();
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
                            Ok(response) => renderer.render_info(&format!(
                                "delete `{del_id}`: deleted={}",
                                response.deleted
                            )),
                            Err(err) => renderer.render_error(&engine_error_message(&err)),
                        }
                    }
                    SlashCommand::Model(next_model) => {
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
                                renderer
                                    .render_info(&format!("switched model to `{current_model}`"));
                            }
                            Err(e) => renderer.render_error(&e),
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
            req.provider_options.reasoning_effort = reasoning_effort;
            last_exit_code = self
                .run_interactive_turn(&renderer, &current_model, req, &mut header)
                .await;
        }
        last_exit_code
    }
}
