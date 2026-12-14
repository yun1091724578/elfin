use super::core::CliService;
use crate::commands::SettingsCommand;
use crate::config::{validate_api_name, ProviderPreset, ResolvedUiMode};
use crate::editor::sanitize_terminal_text;
use crate::render::HeaderState;
use crate::render::Renderer;
use crate::settings::switch_settings_provider;
use crate::settings::{
    build_live_provider_config, load_settings_sync, redact_api_key, save_settings_sync,
    settings_match_target_scope, CliSettings,
};
use corin::core::{run_blocking_io, CancelToken};
use std::path::Path;

impl CliService {
    pub(crate) fn effective_settings(
        persisted: &CliSettings,
        runtime_api_key: Option<&str>,
    ) -> CliSettings {
        let mut effective = persisted.clone();
        if let Some(key) = runtime_api_key.map(str::trim).filter(|k| !k.is_empty()) {
            effective.api_key = Some(key.to_string());
            effective.api_key_env = None;
        }
        effective
    }

    pub(crate) async fn collect_provider_aliases(
        &self,
        settings: &CliSettings,
        carry_model: Option<&str>,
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
        if let Some(provider) = &self.provider_client {
            if let Ok(models) = provider.list_models_with(self.engine_call_opts()).await {
                existing_aliases = models
                    .into_iter()
                    .filter(|m| m.provider == provider_name)
                    .map(|m| m.alias)
                    .collect();
            }
        }
        if let Some(cm) = carry_model.filter(|m| *m != "default") {
            if !existing_aliases.iter().any(|a| a == cm) {
                existing_aliases.push(cm.to_string());
            }
        }
        Ok((preset, existing_aliases))
    }

    pub(crate) async fn load_initial_settings(&self, current_model: &str) -> CliSettings {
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
            let preserved_mcp = settings.mcp_servers;
            let preserved_spill = settings.spill_dir;
            settings = CliSettings::default();
            settings.mcp_servers = preserved_mcp;
            settings.spill_dir = preserved_spill;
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

    pub(crate) fn settings_have_key(&self, settings: &CliSettings) -> bool {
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

    pub(crate) async fn apply_and_persist_settings(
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
        let prev_provider_name = prev_effective
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("deepseek");
        let next_provider_name = next_effective
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("deepseek");
        let carry_for_next = prev_provider_name
            .eq_ignore_ascii_case(next_provider_name)
            .then_some(current_model.as_str());
        let (_, prev_aliases) = self
            .collect_provider_aliases(&prev_effective, Some(current_model.as_str()))
            .await?;
        let (preset, next_aliases) = self
            .collect_provider_aliases(&next_effective, carry_for_next)
            .await?;

        let ca_cert = self.config.ca_cert_path.as_deref();
        let prev_provider_cfg =
            build_live_provider_config(&prev_effective, &prev_aliases, ca_cert).ok();
        let provider_cfg = build_live_provider_config(&next_effective, &next_aliases, ca_cert)?;
        let effective_model = provider_cfg
            .default_model
            .clone()
            .unwrap_or_else(|| preset.default_model().to_string());

        if let Some(updater) = &self.provider_config_updater {
            updater(provider_cfg).await?;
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
                if let (Some(updater), Some(rollback_cfg)) =
                    (&self.provider_config_updater, prev_provider_cfg)
                {
                    let _ = updater(rollback_cfg).await;
                }
                return Err(e);
            }
        }

        *current_model = effective_model.clone();
        header.model = effective_model;

        let loc = self.config.settings_path.as_deref().unwrap_or("in-memory");
        Ok(loc.to_string())
    }

    pub(crate) fn redacted_settings_fields(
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

    pub(crate) fn format_ca_cert_setting(
        resolved: Option<(std::path::PathBuf, elfin_provider::CaCertSource)>,
    ) -> String {
        match resolved {
            Some((path, src)) => format!("{} ({})", path.display(), src.label()),
            None => "(system default)".to_string(),
        }
    }

    pub(crate) fn format_settings_summary(&self, settings: &CliSettings) -> String {
        let resolved_ca =
            elfin_provider::resolve_ca_cert_with_source(self.config.ca_cert_path.as_deref());
        self.format_settings_summary_with_ca(settings, resolved_ca)
    }

    pub(crate) fn format_settings_summary_with_ca(
        &self,
        settings: &CliSettings,
        resolved_ca: Option<(std::path::PathBuf, elfin_provider::CaCertSource)>,
    ) -> String {
        let (provider_name, api, base_url, key_desc, model) =
            self.redacted_settings_fields(settings);
        let path = sanitize_terminal_text(
            self.config
                .settings_path
                .as_deref()
                .unwrap_or("(in-memory)"),
        );
        let provider_name = sanitize_terminal_text(&provider_name);
        let api = sanitize_terminal_text(&api);
        let base_url = sanitize_terminal_text(&base_url);
        let key_desc = sanitize_terminal_text(&key_desc);
        let model = sanitize_terminal_text(&model);
        let ca_desc = sanitize_terminal_text(&Self::format_ca_cert_setting(resolved_ca));
        let sandbox_desc = sanitize_terminal_text(&crate::sandbox::format_sandbox_badge(
            &self.config.sandbox_status,
            self.config.sandbox_proxy_summary.as_deref(),
        ));
        format!(
            "settings ({path}):\n  provider: {provider_name}\n  api:      {api}\n  base_url: {base_url}\n  api_key:  {key_desc}\n  model:    {model}\n  ca_cert:  {ca_desc}\n  {sandbox_desc}\n\n\
            Usage (changes apply immediately and save to settings.json):\n  \
            /settings setup                  Interactive wizard (base_url, api_key, model)\n  \
            /settings base_url <url>         Set API base URL\n  \
            /settings api_key <key>          Set API key (or ${{ENV_VAR}})\n  \
            /settings model <id>             Set default model\n  \
            /settings provider <name>        deepseek | openai | anthropic | openrouter | moonshot\n  \
            /settings api <wire>             openai-completions | openai-responses | anthropic-messages\n  \
            /settings clear_key              Clear saved api_key"
        )
    }

    pub(crate) async fn prompt_setting_field(
        &self,
        label: &str,
        current_display: &str,
        cancel: CancelToken,
    ) -> Result<Option<String>, String> {
        self.io
            .write_out_sanitized(&format!("  {label} [{current_display}]: "));
        self.io.flush();
        let prompt_cancel = CancelToken::link_all([&self.lifecycle_cancel, &cancel]);
        match self.io.read_line(prompt_cancel).await? {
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

    pub(crate) async fn prompt_secret_field(
        &self,
        label: &str,
        current_display: &str,
        cancel: CancelToken,
    ) -> Result<Option<String>, String> {
        self.io
            .write_out_sanitized(&format!("  {label} [{current_display}]: "));
        self.io.flush();
        let prompt_cancel = CancelToken::link_all([&self.lifecycle_cancel, &cancel]);
        match self.io.read_secret_line(prompt_cancel).await? {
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
}

pub(crate) struct SettingsSession<'a> {
    pub(crate) active: &'a mut CliSettings,
    pub(crate) runtime_api_key: &'a mut Option<String>,
    pub(crate) current_model: &'a mut String,
    pub(crate) header: &'a mut HeaderState,
}

impl CliService {
    pub(crate) async fn handle_settings(
        &self,
        cmd: SettingsCommand,
        renderer: &Renderer,
        session: &mut SettingsSession<'_>,
        cancel: CancelToken,
    ) {
        let active_settings = &mut *session.active;
        let runtime_api_key = &mut *session.runtime_api_key;
        let current_model = &mut *session.current_model;
        let header = &mut *session.header;
        // Validate edits on a copy and only publish after provider update and persistence.
        let mut next = active_settings.clone();
        let (summary, clear_runtime) = match cmd {
            SettingsCommand::Menu => {
                return {
                    if renderer.mode() == ResolvedUiMode::Json {
                        renderer.render_error(
                            "/settings menu requires interactive mode (unavailable with --json)",
                        );
                        return;
                    }
                    let mut changed = false;
                    loop {
                        let display_settings =
                            Self::effective_settings(active_settings, runtime_api_key.as_deref());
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
                            .select_menu("Elfin Settings", &items, cancel.clone())
                            .await
                        {
                            Ok(Some(idx)) => {
                                changed = true;
                                let mut next = active_settings.clone();
                                let mut clears_runtime_key = false;
                                let prompt_res: Result<bool, String> = match idx {
                                    0 => {
                                        match self
                                            .prompt_setting_field(
                                                "base_url",
                                                &cur_url,
                                                cancel.clone(),
                                            )
                                            .await
                                        {
                                            Ok(Some(v)) => {
                                                next.base_url = Some(v);
                                                Ok(true)
                                            }
                                            Ok(None) => Ok(false),
                                            Err(e) => Err(e),
                                        }
                                    }
                                    1 => {
                                        match self
                                            .prompt_secret_field(
                                                "api_key",
                                                &cur_key,
                                                cancel.clone(),
                                            )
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
                                        }
                                    }
                                    2 => {
                                        match self
                                            .prompt_setting_field(
                                                "model",
                                                cur_model,
                                                cancel.clone(),
                                            )
                                            .await
                                        {
                                            Ok(Some(v)) => {
                                                next.model = Some(v);
                                                Ok(true)
                                            }
                                            Ok(None) => Ok(false),
                                            Err(e) => Err(e),
                                        }
                                    }
                                    3 => match self
                                        .prompt_setting_field(
                                            "provider",
                                            preset.name(),
                                            cancel.clone(),
                                        )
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
                                        .prompt_setting_field("api", cur_api, cancel.clone())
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
                                                active_settings,
                                                &next,
                                                runtime_api_key.as_deref(),
                                                next_rk,
                                                current_model,
                                                header,
                                            )
                                            .await
                                        {
                                            Ok(loc) => {
                                                *active_settings = next;
                                                if clears_runtime_key {
                                                    *runtime_api_key = None;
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
                                    self.io.write_out_sanitized(&format!(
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
            }
            SettingsCommand::Show => {
                return {
                    let display_settings =
                        Self::effective_settings(active_settings, runtime_api_key.as_deref());
                    if renderer.mode() == ResolvedUiMode::Json {
                        let (provider, api, base_url, api_key, model) =
                            self.redacted_settings_fields(&display_settings);
                        let resolved_ca = elfin_provider::resolve_ca_cert_with_source(
                            self.config.ca_cert_path.as_deref(),
                        );
                        let ca_cert = resolved_ca
                            .as_ref()
                            .map(|(p, _)| p.to_string_lossy().into_owned());
                        let ca_cert_source = resolved_ca.as_ref().map(|(_, s)| s.label());
                        let line = serde_json::json!({
                            "type": "cli_settings",
                            "provider": provider,
                            "api": api,
                            "base_url": base_url,
                            "api_key": api_key,
                            "model": model,
                            "ca_cert": ca_cert,
                            "ca_cert_source": ca_cert_source,
                            "sandbox_status": self.config.sandbox_status,
                            "sandbox_badge": crate::sandbox::format_sandbox_badge(
                                &self.config.sandbox_status,
                                self.config.sandbox_proxy_summary.as_deref(),
                            ),
                            "sandbox_proxy_summary": self.config.sandbox_proxy_summary,
                        })
                        .to_string();
                        self.io.write_err(&format!("{line}\n"));
                        self.io.flush();
                    } else {
                        self.io.write_out_sanitized(&format!(
                            "{}\n",
                            self.format_settings_summary(&display_settings)
                        ));
                        self.io.flush();
                    }
                }
            }
            SettingsCommand::Setup => {
                return {
                    if renderer.mode() == ResolvedUiMode::Json {
                        renderer.render_error(
                            "/settings setup requires interactive mode (unavailable with --json)",
                        );
                        return;
                    }
                    let display_settings =
                        Self::effective_settings(active_settings, runtime_api_key.as_deref());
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
                    self.io
                        .write_out("Configure settings (press Enter to keep current value):\n");
                    self.io.flush();
                    let url_res = self
                        .prompt_setting_field("base_url", &cur_url, cancel.clone())
                        .await;
                    let key_res = match url_res {
                        Ok(v) => {
                            if let Some(u) = v {
                                next.base_url = Some(u);
                            }
                            self.prompt_secret_field("api_key", &cur_key, cancel.clone())
                                .await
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
                            self.prompt_setting_field("model", cur_model, cancel.clone())
                                .await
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
                                    active_settings,
                                    &next,
                                    runtime_api_key.as_deref(),
                                    next_rk,
                                    current_model,
                                    header,
                                )
                                .await
                            {
                                Ok(loc) => {
                                    *active_settings = next;
                                    if clears_runtime_key {
                                        *runtime_api_key = None;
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
            }
            SettingsCommand::SetBaseUrl(url) => {
                let summary = format!("base_url={}", elfin_ir::redact_url(&url));
                next.base_url = Some(url);
                (summary, false)
            }
            SettingsCommand::SetApiKey(key) => {
                let summary = format!("api_key={}", redact_api_key(&key));
                next.api_key = Some(key);
                next.api_key_env = None;
                (summary, true)
            }
            SettingsCommand::SetModel(model) => {
                let summary = format!("model={model}");
                next.model = Some(model);
                (summary, false)
            }
            SettingsCommand::SetProvider(raw) => {
                let preset = match ProviderPreset::parse(&raw) {
                    Ok(preset) => preset,
                    Err(e) => return renderer.render_error(&e),
                };
                let changed = switch_settings_provider(&mut next, preset);
                (format!("provider={}", preset.name()), changed)
            }
            SettingsCommand::SetApi(api) => {
                if let Err(e) = validate_api_name(&api) {
                    return renderer.render_error(&e);
                }
                let summary = format!("api={api}");
                next.api = Some(api);
                (summary, false)
            }
            SettingsCommand::ClearApiKey => {
                next.api_key = None;
                next.api_key_env = None;
                ("cleared saved api_key".into(), true)
            }
        };
        let key = runtime_api_key.as_deref();
        let next_key = if clear_runtime { None } else { key };
        match self
            .apply_and_persist_settings(
                active_settings,
                &next,
                key,
                next_key,
                current_model,
                header,
            )
            .await
        {
            Ok(loc) => {
                *active_settings = next;
                if clear_runtime {
                    *runtime_api_key = None;
                }
                renderer.render_info(&format!("{summary} (saved to {loc})"));
            }
            Err(e) => renderer.render_error(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_provider::CaCertSource;
    use std::path::PathBuf;

    #[test]
    fn n3_format_ca_cert_setting_surfaces_all_sources_and_default() {
        assert_eq!(CliService::format_ca_cert_setting(None), "(system default)");
        assert_eq!(
            CliService::format_ca_cert_setting(Some((
                PathBuf::from("/corp/root.pem"),
                CaCertSource::Explicit
            ))),
            "/corp/root.pem (--ca-cert)"
        );
        assert_eq!(
            CliService::format_ca_cert_setting(Some((
                PathBuf::from("/env/elfin.pem"),
                CaCertSource::ElfinCaCertEnv
            ))),
            "/env/elfin.pem (ELFIN_CA_CERT)"
        );
        assert_eq!(
            CliService::format_ca_cert_setting(Some((
                PathBuf::from("/ambient/ssl.pem"),
                CaCertSource::SslCertFileEnv
            ))),
            "/ambient/ssl.pem (SSL_CERT_FILE)"
        );
    }
}
