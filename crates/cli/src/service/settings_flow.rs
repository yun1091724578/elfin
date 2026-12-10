use super::core::CliService;
use crate::config::ProviderPreset;
use crate::render::HeaderState;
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
        if let Some(provider) = &self.provider_client {
            if let Ok(models) = provider.list_models_with(self.engine_call_opts()).await {
                existing_aliases = models
                    .into_iter()
                    .filter(|m| m.provider == provider_name)
                    .map(|m| m.alias)
                    .collect();
            }
        }
        if current_model != "default" && !existing_aliases.iter().any(|a| a == current_model) {
            existing_aliases.push(current_model.to_string());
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
        let (_, prev_aliases) = self
            .collect_provider_aliases(&prev_effective, current_model)
            .await?;
        let (preset, next_aliases) = self
            .collect_provider_aliases(&next_effective, current_model)
            .await?;

        let prev_provider_cfg = build_live_provider_config(&prev_effective, &prev_aliases).ok();
        let provider_cfg = build_live_provider_config(&next_effective, &next_aliases)?;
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

    pub(crate) fn format_settings_summary(&self, settings: &CliSettings) -> String {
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

    pub(crate) async fn prompt_setting_field(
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
}
