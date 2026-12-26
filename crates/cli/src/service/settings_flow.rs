use super::core::CliService;
use super::quick_actions::{ModelPickOutcome, ProfileMenuOutcome};
use crate::commands::{SettingsCommand, SettingsField};
use crate::config::{validate_api_name, ProviderPreset, ResolvedUiMode};
use crate::editor::sanitize_terminal_text;
use crate::render::HeaderState;
use crate::render::Renderer;
use crate::settings::{
    build_live_provider_config_with_options, load_settings_sync, redact_api_key,
    settings_match_target_scope, update_settings_sync, CliSettings, SettingsPatch,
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
        settings.fill_from_active_profile();
        let disk = settings.current_as_profile();
        let cli_preset = self
            .config
            .provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok());
        if !settings_match_target_scope(&settings, cli_preset, self.config.base_url.as_deref())
            .unwrap_or(false)
        {
            settings.active_profile = None;
            settings.provider = None;
            settings.api = None;
            settings.base_url = None;
            settings.api_key = None;
            settings.api_key_env = None;
            settings.model = None;
            settings.reasoning = None;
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
        if self.config.connection_overridden_by_cli {
            let preset = settings.preset();
            if self
                .runtime_api_key
                .as_ref()
                .is_some_and(|key| Some(key) != disk.api_key.as_ref())
                || settings.api_key_env != disk.api_key_env
                || settings.model.as_deref().unwrap_or(preset.default_model())
                    != disk.model.as_deref().unwrap_or(preset.default_model())
                || settings.api.as_deref().unwrap_or(preset.default_api())
                    != disk.api.as_deref().unwrap_or(preset.default_api())
            {
                settings.active_profile = None;
            }
        }
        settings.reasoning = self.config.reasoning;
        settings
    }

    pub(crate) fn credential_warning(settings: &CliSettings) -> Option<String> {
        use crate::provider_config::{resolve_credential, Credential};
        match resolve_credential(settings.api_key.as_deref(), settings.api_key_env.as_deref()) {
            Ok(Credential::ExplicitMissingEnv(var)) => Some(format!("Missing environment variable ${{{var}}}. Set it before launch or use /settings setup.")),
            Err(e) => Some(e),
            _ => None,
        }
    }

    pub(crate) fn settings_have_key(&self, settings: &CliSettings) -> bool {
        use crate::provider_config::{default_env, resolve_credential, Credential};
        match resolve_credential(settings.api_key.as_deref(), settings.api_key_env.as_deref()) {
            Ok(Credential::Resolved(_)) => true,
            Ok(Credential::Unconfigured) => {
                default_env(settings.preset(), settings.effective_base_url())
                    .is_none_or(|name| std::env::var(name).is_ok_and(|v| !v.trim().is_empty()))
            }
            _ => false,
        }
    }

    pub(super) async fn persist_patch(
        &self,
        patch: SettingsPatch,
    ) -> Result<Option<CliSettings>, String> {
        let Some(path) = self.config.settings_path.clone() else {
            return Ok(None);
        };
        run_blocking_io(CancelToken::new(), move |_| {
            update_settings_sync(Path::new(&path), |disk| disk.apply_patch(&patch))
        })
        .await
        .map_err(|e| format!("save settings failed: {e:?}"))?
        .map(Some)
    }

    pub(crate) async fn apply_and_persist_settings(
        &self,
        session: &mut SettingsSession<'_>,
        renderer: &Renderer,
        patch: SettingsPatch,
    ) -> Result<String, String> {
        let prev = &*session.active;
        let mut next = prev.clone();
        next.apply_patch(&patch)?;
        let origin_changed = matches!(
            &patch,
            SettingsPatch::SetBaseUrl { .. } | SettingsPatch::ConfigureSetup { .. }
        ) && crate::settings::base_url_origin_changed(
            prev.effective_base_url(),
            next.effective_base_url(),
        );
        let clear_runtime = origin_changed
            || match &patch {
                SettingsPatch::SwitchProvider { preset } => *preset != prev.preset(),
                SettingsPatch::SetBaseUrl {
                    clear_credentials, ..
                } => *clear_credentials,
                SettingsPatch::ConfigureSetup {
                    clear_credentials,
                    provider_changed,
                    new_api_key,
                    ..
                } => *clear_credentials || *provider_changed || new_api_key.is_some(),
                SettingsPatch::SetCredential { .. }
                | SettingsPatch::ClearCredential { .. }
                | SettingsPatch::ActivateProfile { .. }
                | SettingsPatch::UpsertProfile { activate: true, .. } => true,
                _ => false,
            };
        let prev_runtime_key = session.runtime_api_key.as_deref();
        let next_runtime_key = if clear_runtime {
            None
        } else {
            prev_runtime_key
        };
        let current_model = &mut *session.current_model;
        let prev_effective = Self::effective_settings(prev, prev_runtime_key);
        let next_effective = Self::effective_settings(&next, next_runtime_key);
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
            build_live_provider_config_with_options(&prev_effective, &prev_aliases, ca_cert, true)
                .ok();
        let provider_cfg =
            build_live_provider_config_with_options(&next_effective, &next_aliases, ca_cert, true)?;
        let effective_model = provider_cfg
            .default_model
            .clone()
            .unwrap_or_else(|| preset.default_model().to_string());

        let saves_connection = matches!(
            &patch,
            SettingsPatch::ConfigureSetup { .. }
                | SettingsPatch::SwitchProvider { .. }
                | SettingsPatch::ActivateProfile { .. }
                | SettingsPatch::UpsertProfile { activate: true, .. }
        );
        let commit = async {
            if let Some(updater) = &self.provider_config_updater {
                updater(provider_cfg).await?;
            }
            self.persist_patch(patch).await
        }
        .await;
        match commit {
            Ok(Some(disk)) => {
                // Archives must be built from persisted fields, never from CLI defaults or keys.
                next.profiles = disk.profiles;
                if saves_connection {
                    *session.connection_detached = false;
                }
            }
            Ok(None) => {}
            Err(err) => {
                if let (Some(updater), Some(rollback)) =
                    (&self.provider_config_updater, prev_provider_cfg)
                {
                    updater(rollback)
                        .await
                        .map_err(|e| format!("{err}; provider rollback failed: {e}"))?;
                }
                return Err(err);
            }
        }
        *session.active = next;
        if clear_runtime {
            *session.runtime_api_key = None;
        }
        if origin_changed {
            renderer.render_info(
                "Base URL origin changed. Cleared previous credentials for this connection.",
            );
        }
        *current_model = effective_model.clone();
        session.header.model = effective_model;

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
            let Some(env_var) =
                crate::provider_config::default_env(preset, settings.effective_base_url())
            else {
                return (
                    preset.name().to_string(),
                    api,
                    base_url,
                    "(not set)".to_string(),
                    model,
                );
            };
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
        let (live_sandbox, live_access, live_permission) = match self.access_controller.as_ref() {
            Some(ctrl) => {
                let snap = ctrl.snapshot();
                (
                    snap.sandbox_status,
                    snap.profile,
                    Some(snap.permission_mode),
                )
            }
            None => (
                self.config.sandbox_status.clone(),
                self.config.access_profile,
                settings.permission_mode,
            ),
        };
        let sandbox_desc = sanitize_terminal_text(&crate::sandbox::format_sandbox_badge(
            &live_sandbox,
            self.config.sandbox_proxy_summary.as_deref(),
        ));
        let profile_desc =
            sanitize_terminal_text(settings.active_profile.as_deref().unwrap_or("(default)"));
        let perm_desc = live_permission
            .map(|m| m.label())
            .unwrap_or("auto (default)");
        let reasoning_desc = settings.reasoning.map(|r| r.as_str()).unwrap_or("default");
        format!(
            "settings ({path}):\n  profile:  {profile_desc} ({} saved)\n  provider: {provider_name}\n  api:      {api}\n  base_url: {base_url}\n  api_key:  {key_desc}\n  model:    {model}\n  reasoning: {reasoning_desc}\n  access:   {}\n  perm:     {perm_desc}\n  ca_cert:  {ca_desc}\n  {sandbox_desc}\n\n\
            Usage (changes apply immediately and save to settings.json):\n  \
            /settings                        Interactive menu (profiles, provider, model, api, perm)\n  \
            /settings setup                  Interactive wizard (provider, api, base_url, api_key, model)\n  \
            /settings profile [name]         Manage or switch saved model profiles\n  \
            /settings provider [name]        deepseek | openai | anthropic | openrouter | moonshot\n  \
            /settings model [id]             Pick or set default model\n  \
            /settings api [wire]             openai-completions | openai-responses | anthropic-messages\n  \
            /settings base_url [url]         Set API base URL\n  \
            /settings api_key [key]          Set API key (or ${{ENV_VAR}})\n  \
            /settings permission_mode [mode] Pick or set default permission mode (auto|accept-edits|bypass)\n  \
            /settings clear_key              Clear saved api_key",
            settings.profiles.len(),
            live_access.display_title()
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
    pub(crate) connection_detached: &'a mut bool,
    pub(crate) runtime_api_key: &'a mut Option<String>,
    pub(crate) current_model: &'a mut String,
    pub(crate) header: &'a mut HeaderState,
}

impl CliService {
    async fn edit_settings_field_interactive(
        &self,
        field: SettingsField,
        renderer: &Renderer,
        session: &mut SettingsSession<'_>,
        cancel: CancelToken,
    ) -> Result<bool, String> {
        let active_settings = &mut *session.active;
        let runtime_api_key = &mut *session.runtime_api_key;
        let header = &mut *session.header;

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

        let expected_active_profile = active_settings.active_profile.clone();
        let patch = match field {
            SettingsField::Profile => match self
                .manage_profiles_menu(active_settings, cancel)
                .await?
            {
                ProfileMenuOutcome::Activated(name) => {
                    Some(SettingsPatch::ActivateProfile { name })
                }
                ProfileMenuOutcome::Added(patch) => Some(*patch),
                ProfileMenuOutcome::Deleted(name) => Some(SettingsPatch::DeleteProfile { name }),
                ProfileMenuOutcome::Cancelled => None,
            },
            SettingsField::Provider => {
                self.select_provider_menu(preset, cancel)
                    .await?
                    .map(|preset| {
                        if let Some((name, _)) = active_settings.profiles.iter().find(|(_, p)| {
                            p.provider
                                .as_deref()
                                .is_some_and(|pv| pv.eq_ignore_ascii_case(preset.name()))
                        }) {
                            SettingsPatch::ActivateProfile { name: name.clone() }
                        } else {
                            SettingsPatch::SwitchProvider { preset }
                        }
                    })
            }
            SettingsField::Model => match self
                .pick_model_interactive(cur_model, active_settings, cancel.clone())
                .await?
            {
                ModelPickOutcome::SwitchProfile(name) => {
                    Some(SettingsPatch::ActivateProfile { name })
                }
                ModelPickOutcome::SwitchModel(model) => Some(SettingsPatch::SetModel {
                    expected_active_profile,
                    model,
                }),
                ModelPickOutcome::AddProfile => {
                    self.run_add_profile_wizard(active_settings, cancel).await?
                }
                ModelPickOutcome::Cancelled => None,
            },
            SettingsField::Api => {
                self.select_api_menu(cur_api, cancel)
                    .await?
                    .map(|api| SettingsPatch::SetApi {
                        expected_active_profile,
                        api,
                    })
            }
            SettingsField::BaseUrl => self
                .prompt_setting_field("base_url", &cur_url, cancel)
                .await?
                .map(|url| active_settings.base_url_patch(url)),
            SettingsField::ApiKey => self
                .prompt_secret_field("api_key", &cur_key, cancel)
                .await?
                .map(|key| SettingsPatch::SetCredential {
                    expected_active_profile,
                    api_key: Some(key),
                    api_key_env: None,
                }),
            SettingsField::PermissionMode => {
                const MODES: &[elfin_ir::PermissionMode] = &[
                    elfin_ir::PermissionMode::Auto,
                    elfin_ir::PermissionMode::AcceptEdits,
                    elfin_ir::PermissionMode::BypassPermissions,
                ];
                let m_labels = vec![
                    "auto — smart L1 classifier + confirm risky actions".to_string(),
                    "accept-edits — auto-allow workspace edits, confirm shell/web".to_string(),
                    "bypass — skip all confirmation prompts".to_string(),
                ];
                match self
                    .io
                    .select_menu("Default permission mode", &m_labels, cancel)
                    .await?
                {
                    Some(m_idx) => {
                        let chosen = MODES[m_idx];
                        let loc = self
                            .save_permission_mode(chosen, active_settings, header)
                            .await?;
                        renderer.render_info(&format!(
                            "permission_mode={} (saved to {loc})",
                            chosen.label()
                        ));
                        return Ok(true);
                    }
                    None => None,
                }
            }
        };
        let Some(patch) = patch else { return Ok(false) };
        let loc = self
            .apply_and_persist_settings(session, renderer, patch)
            .await?;
        renderer.render_info(&format!(
            "saved settings to {loc} (model={})",
            session.current_model
        ));
        Ok(true)
    }

    async fn setup_patch(
        &self,
        current: &CliSettings,
        tui: bool,
        cancel: CancelToken,
    ) -> Result<SettingsPatch, String> {
        let label = |en, zh| if tui { crate::ui_text::tr(en, zh) } else { en };
        self.io.write_out(label(
            "Configure settings (Enter keeps the displayed value, Ctrl+C cancels). Use ${ENV_VAR} for a key reference.\n",
            "连接模型服务，Enter 保留显示值，Ctrl+C 取消。可用 ${环境变量名} 引用密钥。\n",
        ));
        let old = current.preset();
        let preset = self
            .prompt_setting_field(
                label("1/5 provider", "1/5 服务商"),
                old.name(),
                cancel.clone(),
            )
            .await?
            .as_deref()
            .map(ProviderPreset::parse)
            .transpose()?
            .unwrap_or(old);
        let provider_changed = old != preset;
        let default_api = if provider_changed {
            preset.default_api()
        } else {
            current
                .api
                .as_deref()
                .unwrap_or_else(|| preset.default_api())
        };
        let api = self
            .prompt_setting_field(
                label("2/5 api", "2/5 接口协议"),
                default_api,
                cancel.clone(),
            )
            .await?
            .unwrap_or_else(|| default_api.into());
        validate_api_name(&api)?;
        let default_url = if provider_changed {
            preset.default_base_url()
        } else {
            current.effective_base_url()
        };
        let base_url = self
            .prompt_setting_field(
                label("3/5 base_url", "3/5 服务地址"),
                &elfin_ir::redact_url(default_url),
                cancel.clone(),
            )
            .await?
            .unwrap_or_else(|| default_url.into());
        if elfin_provider::config::canonical_endpoint(&base_url).is_none() {
            return Err("invalid base_url".into());
        }
        let clear_credentials = provider_changed
            || crate::settings::base_url_origin_changed(current.effective_base_url(), &base_url);
        let key_display = if clear_credentials {
            None
        } else {
            current.api_key.as_deref().map(redact_api_key).or_else(|| {
                current
                    .api_key_env
                    .as_ref()
                    .map(|name| format!("${{{name}}}"))
            })
        }
        .unwrap_or_else(|| "(not set)".into());
        let new_api_key = self
            .prompt_secret_field(
                label("4/5 api_key", "4/5 密钥"),
                &key_display,
                cancel.clone(),
            )
            .await?;
        if let Some(key) = &new_api_key {
            elfin_provider::config::validate_env_placeholder_syntax(key)?;
        }
        let default_model = if provider_changed {
            preset.default_model()
        } else {
            current
                .model
                .as_deref()
                .unwrap_or_else(|| preset.default_model())
        };
        let model = self
            .prompt_setting_field(
                label("5/5 model", "5/5 模型"),
                default_model,
                cancel.clone(),
            )
            .await?
            .unwrap_or_else(|| default_model.into());
        if cancel.is_cancelled() || self.lifecycle_cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        Ok(SettingsPatch::ConfigureSetup {
            preset,
            provider_changed,
            api,
            base_url,
            clear_credentials,
            new_api_key,
            model,
        })
    }

    pub(crate) async fn handle_settings(
        &self,
        cmd: SettingsCommand,
        renderer: &Renderer,
        session: &mut SettingsSession<'_>,
        cancel: CancelToken,
    ) {
        if let SettingsCommand::EditField(field) = cmd {
            if renderer.mode() == ResolvedUiMode::Json {
                renderer.render_error(
                    "/settings interactive selector requires interactive mode (unavailable with --json)",
                );
                return;
            }
            if let Err(e) = self
                .edit_settings_field_interactive(field, renderer, session, cancel)
                .await
            {
                renderer.render_error(&e);
            }
            return;
        }
        if matches!(cmd, SettingsCommand::Menu) {
            if renderer.mode() == ResolvedUiMode::Json {
                renderer.render_error(
                    "/settings menu requires interactive mode (unavailable with --json)",
                );
                return;
            }
            let mut changed = false;
            loop {
                let display_settings =
                    Self::effective_settings(session.active, session.runtime_api_key.as_deref());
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
                let cur_profile = display_settings
                    .active_profile
                    .as_deref()
                    .unwrap_or("(default)");
                let cur_perm = session
                    .header
                    .permission_mode
                    .or(display_settings.permission_mode)
                    .map(|m| m.label())
                    .unwrap_or("auto");
                let items = vec![
                    format!(
                        "profile         : {cur_profile} ({} saved)",
                        display_settings.profiles.len()
                    ),
                    format!("provider        : {}", preset.name()),
                    format!("model           : {cur_model}"),
                    format!("api             : {cur_api}"),
                    format!("base_url        : {cur_url}"),
                    format!("api_key         : {cur_key}"),
                    format!("permission_mode : {cur_perm}"),
                    "clear_key".to_string(),
                ];
                match self
                    .io
                    .select_menu(
                        "Elfin Settings (↑/↓ + Enter, Esc to close)",
                        &items,
                        cancel.clone(),
                    )
                    .await
                {
                    Ok(Some(idx)) => {
                        changed = true;
                        let field = match idx {
                            0 => Some(SettingsField::Profile),
                            1 => Some(SettingsField::Provider),
                            2 => Some(SettingsField::Model),
                            3 => Some(SettingsField::Api),
                            4 => Some(SettingsField::BaseUrl),
                            5 => Some(SettingsField::ApiKey),
                            6 => Some(SettingsField::PermissionMode),
                            _ => None,
                        };
                        if let Some(f) = field {
                            if let Err(e) = self
                                .edit_settings_field_interactive(
                                    f,
                                    renderer,
                                    session,
                                    cancel.clone(),
                                )
                                .await
                            {
                                renderer.render_error(&e);
                                if self
                                    .access_controller
                                    .as_ref()
                                    .is_some_and(|ctrl| ctrl.gate.is_frozen())
                                {
                                    return;
                                }
                            }
                        } else {
                            let patch = SettingsPatch::ClearCredential {
                                expected_active_profile: session.active.active_profile.clone(),
                            };
                            match self
                                .apply_and_persist_settings(session, renderer, patch)
                                .await
                            {
                                Ok(loc) => {
                                    renderer.render_info(&format!(
                                        "cleared saved api_key (saved to {loc})"
                                    ));
                                }
                                Err(e) => renderer.render_error(&e),
                            }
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
            return;
        }
        let active_settings = &mut *session.active;
        let runtime_api_key = &mut *session.runtime_api_key;
        let header = &mut *session.header;
        let expected_active_profile = active_settings.active_profile.clone();
        let (summary, patch) = match cmd {
            SettingsCommand::Menu | SettingsCommand::EditField(_) => return,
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
                            "sandbox_status": header.sandbox_status,
                            "sandbox_badge": crate::sandbox::format_sandbox_badge(
                                &header.sandbox_status,
                                self.config.sandbox_proxy_summary.as_deref(),
                            ),
                            "sandbox_proxy_summary": header.sandbox_proxy_summary.as_ref().filter(|_| header.sandbox_status.mode != elfin_ir::SandboxModeKind::Off),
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
                if renderer.mode() == ResolvedUiMode::Json {
                    return renderer.render_error(
                        "/settings setup requires interactive mode (unavailable with --json)",
                    );
                }
                let current = Self::effective_settings(active_settings, runtime_api_key.as_deref());
                let tui = renderer.mode() == ResolvedUiMode::Tui;
                match self.setup_patch(&current, tui, cancel).await {
                    Ok(patch) => ("updated settings".into(), patch),
                    Err(e) if e == "input closed" || e == "cancelled" => {
                        return renderer.render_info(crate::ui_text::tr(
                            "Setup cancelled. Nothing saved.",
                            "已取消配置，未保存更改。",
                        ));
                    }
                    Err(e) => return renderer.render_error(&e),
                }
            }
            SettingsCommand::UseProfile(name) => (
                format!("profile={name}"),
                SettingsPatch::ActivateProfile { name },
            ),
            SettingsCommand::SetBaseUrl(base_url) => (
                format!("base_url={}", elfin_ir::redact_url(&base_url)),
                active_settings.base_url_patch(base_url),
            ),
            SettingsCommand::SetApiKey(key) => (
                format!("api_key={}", redact_api_key(&key)),
                SettingsPatch::SetCredential {
                    expected_active_profile,
                    api_key: Some(key),
                    api_key_env: None,
                },
            ),
            SettingsCommand::SetModel(model) => (
                format!("model={model}"),
                SettingsPatch::SetModel {
                    expected_active_profile,
                    model,
                },
            ),
            SettingsCommand::SetProvider(raw) => {
                let preset = match ProviderPreset::parse(&raw) {
                    Ok(preset) => preset,
                    Err(e) => return renderer.render_error(&e),
                };
                (
                    format!("provider={}", preset.name()),
                    SettingsPatch::SwitchProvider { preset },
                )
            }
            SettingsCommand::SetApi(api) => {
                if let Err(e) = validate_api_name(&api) {
                    let hint = if api.starts_with("http://") || api.starts_with("https://") {
                        format!("{e} (for endpoint URLs, use /settings base_url <url>)")
                    } else {
                        e
                    };
                    return renderer.render_error(&hint);
                }
                let summary = format!("api={api}");
                (
                    summary,
                    SettingsPatch::SetApi {
                        expected_active_profile,
                        api,
                    },
                )
            }
            SettingsCommand::SetPermissionMode(raw) => {
                let Some(pm) = elfin_ir::PermissionMode::parse_cli(&raw) else {
                    return renderer.render_error(&format!(
                        "unknown permission mode `{raw}` (expected: auto, accept-edits, bypass)"
                    ));
                };
                match self.save_permission_mode(pm, active_settings, header).await {
                    Ok(loc) => renderer
                        .render_info(&format!("permission_mode={} (saved to {loc})", pm.label())),
                    Err(err) => renderer.render_error(&err),
                }
                return;
            }
            SettingsCommand::ClearApiKey => (
                "cleared saved api_key".into(),
                SettingsPatch::ClearCredential {
                    expected_active_profile,
                },
            ),
        };
        match self
            .apply_and_persist_settings(session, renderer, patch)
            .await
        {
            Ok(loc) => renderer.render_info(&format!("{summary} (saved to {loc})")),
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
