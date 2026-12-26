use crate::config::{resolve_ca_cert_path, validate_api_name, CliArgs, ProviderPreset};
use crate::provider_config::{provider_config_for_credential, resolve_credential, Credential};
use elfin_fs::{atomic_write_bytes, sidecar_lock_path, AtomicWriteOptions, FileLockGuard};
use elfin_provider::ProviderPluginConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SETTINGS_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Reusable named provider + model connection profile stored in `~/.elfin/settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(
        default,
        alias = "reasoning_effort",
        skip_serializing_if = "Option::is_none"
    )]
    pub reasoning: Option<elfin_ir::ReasoningSetting>,
}

/// Per-project access posture persisted inside host-owned `~/.elfin/settings.json` (never inside
/// a repository). Elevated postures (`FullAccess` / `FullAccessBypass` / `extra_write_dirs`) are
/// strictly gated on `trust.json` workspace trust at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectAccessSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_profile: Option<elfin_ir::AccessProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_read_dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_write_dirs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CliSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(
        default,
        alias = "reasoning_effort",
        skip_serializing_if = "Option::is_none"
    )]
    pub reasoning: Option<elfin_ir::ReasoningSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, ModelProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<elfin_ir::PermissionMode>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub projects: BTreeMap<String, ProjectAccessSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<elfin_tools::McpServerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<elfin_web::WebPluginConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<elfin_skills::SkillsPluginConfig>,
}

/// Each mutation is replayed against the latest settings while holding the sidecar lock.
#[derive(Clone)]
pub enum SettingsPatch {
    SetPermissionMode(elfin_ir::PermissionMode),
    SaveProjectAccess {
        workspace: String,
        entry: ProjectAccessSettings,
    },
    SetReasoning {
        expected_active_profile: Option<String>,
        reasoning: Option<elfin_ir::ReasoningSetting>,
    },
    SetModel {
        expected_active_profile: Option<String>,
        model: String,
    },
    SetApi {
        expected_active_profile: Option<String>,
        api: String,
    },
    SetBaseUrl {
        expected_active_profile: Option<String>,
        base_url: String,
        clear_credentials: bool,
    },
    SetCredential {
        expected_active_profile: Option<String>,
        api_key: Option<String>,
        api_key_env: Option<String>,
    },
    ClearCredential {
        expected_active_profile: Option<String>,
    },
    SwitchProvider {
        preset: ProviderPreset,
    },
    ActivateProfile {
        name: String,
    },
    UpsertProfile {
        name: String,
        profile: ModelProfile,
        activate: bool,
        allow_overwrite: bool,
    },
    DeleteProfile {
        name: String,
    },
    ConfigureSetup {
        preset: ProviderPreset,
        provider_changed: bool,
        api: String,
        base_url: String,
        clear_credentials: bool,
        new_api_key: Option<String>,
        model: String,
    },
}

impl CliSettings {
    pub fn apply_patch(&mut self, patch: &SettingsPatch) -> Result<(), String> {
        use SettingsPatch::*;
        if !matches!(patch, SetPermissionMode(_) | SaveProjectAccess { .. }) {
            self.fill_from_active_profile();
        }
        match patch {
            SetPermissionMode(mode) => {
                self.permission_mode = Some(*mode);
                return Ok(());
            }
            SaveProjectAccess { workspace, entry } => {
                self.set_project_access(workspace, entry.clone());
                return Ok(());
            }
            ActivateProfile { name } => return self.apply_profile(name),
            UpsertProfile {
                name,
                profile,
                activate,
                allow_overwrite,
            } => {
                if !allow_overwrite
                    && (self.profiles.contains_key(name)
                        || self.untracked_archive_name().as_ref() == Some(name))
                {
                    return Err(format!(
                        "profile `{name}` already exists; confirm overwrite first"
                    ));
                }
                self.upsert_profile(name.clone(), profile.clone(), *activate);
                return Ok(());
            }
            DeleteProfile { name } => {
                return self
                    .delete_profile(name)
                    .then_some(())
                    .ok_or_else(|| format!("profile `{name}` not found"))
            }
            SwitchProvider { preset } => {
                if self.preset() != *preset {
                    self.preserve_current_profile_if_untracked();
                    self.active_profile = None;
                    switch_settings_provider(self, *preset);
                }
                return Ok(());
            }
            ConfigureSetup {
                preset,
                provider_changed,
                api,
                base_url,
                clear_credentials,
                new_api_key,
                model,
            } => {
                let origin_changed = base_url_origin_changed(self.effective_base_url(), base_url);
                if *provider_changed || self.preset() != *preset {
                    self.preserve_current_profile_if_untracked();
                    self.active_profile = None;
                    self.clear_credentials();
                }
                self.provider = Some(preset.name().into());
                self.api = Some(api.clone());
                self.base_url = Some(base_url.clone());
                self.model = Some(model.clone());
                if *clear_credentials || origin_changed || new_api_key.is_some() {
                    self.clear_credentials();
                }
                if let Some(key) = new_api_key {
                    self.api_key = Some(key.clone());
                }
            }
            SetReasoning {
                expected_active_profile,
                reasoning,
            } => {
                self.check_profile(expected_active_profile)?;
                self.reasoning = *reasoning;
            }
            SetModel {
                expected_active_profile,
                model,
            } => {
                self.check_profile(expected_active_profile)?;
                self.model = Some(model.clone());
            }
            SetApi {
                expected_active_profile,
                api,
            } => {
                self.check_profile(expected_active_profile)?;
                self.api = Some(api.clone());
            }
            SetBaseUrl {
                expected_active_profile,
                base_url,
                clear_credentials,
            } => {
                self.check_profile(expected_active_profile)?;
                if *clear_credentials
                    || base_url_origin_changed(self.effective_base_url(), base_url)
                {
                    self.clear_credentials();
                }
                self.base_url = Some(base_url.clone());
            }
            SetCredential {
                expected_active_profile,
                api_key,
                api_key_env,
            } => {
                self.check_profile(expected_active_profile)?;
                self.api_key = api_key.clone();
                self.api_key_env = api_key_env.clone();
            }
            ClearCredential {
                expected_active_profile,
            } => {
                self.check_profile(expected_active_profile)?;
                self.clear_credentials();
            }
        }
        self.sync_active_profile();
        Ok(())
    }

    pub(crate) fn preset(&self) -> ProviderPreset {
        self.provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok())
            .unwrap_or(ProviderPreset::DeepSeek)
    }

    pub(crate) fn effective_base_url(&self) -> &str {
        self.base_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.preset().default_base_url())
    }

    pub(crate) fn base_url_patch(&self, base_url: String) -> SettingsPatch {
        SettingsPatch::SetBaseUrl {
            expected_active_profile: self.active_profile.clone(),
            clear_credentials: base_url_origin_changed(self.effective_base_url(), &base_url),
            base_url,
        }
    }

    fn clear_credentials(&mut self) {
        self.api_key = None;
        self.api_key_env = None;
    }

    fn check_profile(&self, expected: &Option<String>) -> Result<(), String> {
        if self.active_profile != *expected {
            return Err(
                "active profile changed; reselect a profile before editing settings".into(),
            );
        }
        Ok(())
    }

    pub(crate) fn fill_from_active_profile(&mut self) {
        if let Some(p) = self
            .active_profile
            .as_ref()
            .and_then(|name| self.profiles.get(name))
        {
            self.provider = self.provider.take().or_else(|| p.provider.clone());
            self.api = self.api.take().or_else(|| p.api.clone());
            self.base_url = self.base_url.take().or_else(|| p.base_url.clone());
            if self.api_key.is_none() && self.api_key_env.is_none() {
                self.api_key = p.api_key.clone();
                self.api_key_env = p.api_key_env.clone();
            }
            self.model = self.model.take().or_else(|| p.model.clone());
            self.reasoning = self.reasoning.or(p.reasoning);
        }
    }

    /// Snapshot the active top-level provider/model fields as a [`ModelProfile`].
    pub fn current_as_profile(&self) -> ModelProfile {
        ModelProfile {
            provider: self.provider.clone(),
            api: self.api.clone(),
            base_url: self.base_url.clone(),
            api_key: self.api_key.clone(),
            api_key_env: self.api_key_env.clone(),
            model: self.model.clone(),
            reasoning: self.reasoning,
        }
    }

    fn has_flat_provider_config(&self) -> bool {
        self.provider.is_some()
            || self.api.is_some()
            || self.base_url.is_some()
            || self.api_key.is_some()
            || self.api_key_env.is_some()
            || self.model.is_some()
    }

    pub fn untracked_archive_name(&self) -> Option<String> {
        if self.active_profile.is_some() || !self.has_flat_provider_config() {
            return None;
        }
        let snapshot = self.current_as_profile();
        if self.profiles.values().any(|p| p == &snapshot) {
            return None;
        }
        let base = self
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let mut name = base.to_string();
        let mut index = 2;
        while self.profiles.contains_key(&name) {
            name = format!("{base}-{index}");
            index += 1;
        }
        Some(name)
    }

    pub fn suggest_new_profile_name(&self, provider: &str, model: &str) -> String {
        let archive = self.untracked_archive_name();
        let taken =
            |name: &str| self.profiles.contains_key(name) || archive.as_deref() == Some(name);
        if !taken(provider) {
            return provider.to_owned();
        }
        let base = format!("{provider}-{model}");
        let mut name = base.clone();
        let mut index = 2;
        while taken(&name) {
            name = format!("{base}-{index}");
            index += 1;
        }
        name
    }

    pub fn preserve_current_profile_if_untracked(&mut self) {
        if let Some(name) = self.untracked_archive_name() {
            self.profiles.insert(name, self.current_as_profile());
        }
    }

    /// Keep `profiles[active_profile]` in sync after editing top-level fields.
    pub fn sync_active_profile(&mut self) {
        if let Some(active) = self.active_profile.clone() {
            if self.profiles.contains_key(&active) {
                self.profiles.insert(active, self.current_as_profile());
            }
        }
    }

    /// Save or overwrite a named [`ModelProfile`], preserving any untracked current config first.
    pub fn upsert_profile(&mut self, name: String, profile: ModelProfile, activate: bool) {
        self.preserve_current_profile_if_untracked();
        if activate {
            self.load_profile_fields(name.clone(), profile.clone());
        }
        self.profiles.insert(name, profile);
    }

    /// Activate an existing named profile, syncing top-level fields so flat consumers stay aligned.
    pub fn apply_profile(&mut self, name: &str) -> Result<(), String> {
        let Some(profile) = self.profiles.get(name).cloned() else {
            return Err(format!("profile `{name}` not found"));
        };
        if self.active_profile.as_deref() != Some(name) {
            self.preserve_current_profile_if_untracked();
        }
        self.load_profile_fields(name.to_owned(), profile);
        Ok(())
    }

    fn load_profile_fields(&mut self, name: String, profile: ModelProfile) {
        self.provider = profile.provider;
        self.api = profile.api;
        self.base_url = profile.base_url;
        self.api_key = profile.api_key;
        self.api_key_env = profile.api_key_env;
        self.model = profile.model;
        self.reasoning = profile.reasoning;
        self.active_profile = Some(name);
    }

    /// Remove a saved profile by name, clearing `active_profile` if it pointed to it.
    pub fn delete_profile(&mut self, name: &str) -> bool {
        let removed = self.profiles.remove(name).is_some();
        if removed && self.active_profile.as_deref() == Some(name) {
            self.active_profile = None;
        }
        removed
    }

    /// Normalize a canonical workspace path into a stable cross-platform project map key.
    pub fn normalize_project_key(workspace: &str) -> String {
        let trimmed = workspace.trim().replace('\\', "/");
        let trimmed = if trimmed.len() > 1 {
            trimmed.trim_end_matches('/').to_string()
        } else {
            trimmed
        };
        if cfg!(windows) {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed
        }
    }

    /// Look up saved per-project access settings for `canonical_workspace`.
    pub fn project_access(&self, canonical_workspace: &str) -> Option<&ProjectAccessSettings> {
        let target = Self::normalize_project_key(canonical_workspace);
        self.projects
            .iter()
            .find(|(k, _)| Self::normalize_project_key(k) == target)
            .map(|(_, v)| v)
    }

    /// Save or update per-project access settings for `canonical_workspace`.
    pub fn set_project_access(&mut self, canonical_workspace: &str, entry: ProjectAccessSettings) {
        let target = Self::normalize_project_key(canonical_workspace);
        let existing_key = self
            .projects
            .keys()
            .find(|k| Self::normalize_project_key(k) == target)
            .cloned();
        if let Some(old_k) = existing_key {
            self.projects.remove(&old_k);
        }
        self.projects
            .insert(canonical_workspace.trim().to_string(), entry);
    }
}

fn default_home_elfin_dir_from(home_dir: Option<PathBuf>) -> Option<PathBuf> {
    home_dir
        .filter(|p| p.is_absolute())
        .map(|home_dir| home_dir.join(".elfin"))
}

pub fn default_home_elfin_dir() -> Option<PathBuf> {
    default_home_elfin_dir_from(elfin_fs::user_home_dir())
}

fn default_settings_path_from(
    override_path: Option<&str>,
    home_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(trimmed));
    }
    default_home_elfin_dir_from(home_dir).map(|dir| dir.join("settings.json"))
}

/// Resolve the default settings file path from `ELFIN_SETTINGS_PATH` or an absolute
/// home directory via `elfin_fs::user_home_dir()`. Returns `None` (fail-closed ephemeral mode)
/// when no explicit path or absolute home directory exists — never falls back to relative CWD
/// `.elfin/settings.json`.
pub fn default_settings_path() -> Option<PathBuf> {
    let override_path = std::env::var("ELFIN_SETTINGS_PATH").ok();
    default_settings_path_from(override_path.as_deref(), elfin_fs::user_home_dir())
}

pub(crate) fn default_mcp_pins_path_from(
    override_path: Option<&str>,
    home_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(trimmed));
    }
    default_home_elfin_dir_from(home_dir).map(|dir| dir.join("mcp_pins.json"))
}

/// Resolve the default MCP schema pin store path (`~/.elfin/mcp_pins.json` or
/// `ELFIN_MCP_PINS_PATH`) when an absolute home directory exists, enabling cross-restart
/// anti-rug-pull pinning by default without ever falling back to relative CWD.
pub fn default_mcp_pins_path() -> Option<PathBuf> {
    let override_path = std::env::var("ELFIN_MCP_PINS_PATH").ok();
    default_mcp_pins_path_from(override_path.as_deref(), elfin_fs::user_home_dir())
}

/// Validate and canonicalize a host-state path (`pin_store_path`, `settings_path`, `trust_path`)
/// as an [`elfin_fs::OutsideWorkspacePath`] strictly outside `workspace_root` (including via
/// symlinks or relative paths) so an untrusted workspace cannot spoof or overwrite host-owned
/// security state.
pub fn validate_host_state_path_outside_workspace(
    label: &str,
    state_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<elfin_fs::OutsideWorkspacePath, String> {
    elfin_fs::OutsideWorkspacePath::new_optional_workspace(workspace_root, state_path).map_err(
        |reason| match workspace_root {
            Some(ws) => format!(
                "host state `{label}` path `{}` must not resolve inside workspace `{}` ({reason})",
                state_path.display(),
                ws.display()
            ),
            None => format!(
                "host state `{label}` path `{}` is invalid ({reason})",
                state_path.display()
            ),
        },
    )
}

pub fn load_settings_sync(path: &Path) -> Result<CliSettings, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<CliSettings>(&raw)
            .map_err(|e| format!("failed to parse settings `{}`: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(CliSettings::default()),
        Err(e) => Err(format!("failed to read settings `{}`: {e}", path.display())),
    }
}

pub fn update_settings_sync<F>(path: &Path, mutate: F) -> Result<CliSettings, String>
where
    F: FnOnce(&mut CliSettings) -> Result<(), String>,
{
    let lock_path = sidecar_lock_path(path);
    let _lock = FileLockGuard::acquire_blocking(&lock_path, SETTINGS_LOCK_TIMEOUT, || false)
        .map_err(|e| format!("failed to lock settings `{}`: {e}", path.display()))?;
    let mut disk = load_settings_sync(path)?;
    mutate(&mut disk)?;
    write_settings_locked(path, &disk)?;
    Ok(disk)
}

pub fn save_settings_sync(path: &Path, settings: &CliSettings) -> Result<(), String> {
    let lock_path = sidecar_lock_path(path);
    let _lock = FileLockGuard::acquire_blocking(&lock_path, SETTINGS_LOCK_TIMEOUT, || false)
        .map_err(|e| format!("failed to lock settings `{}`: {e}", path.display()))?;
    write_settings_locked(path, settings)
}

fn write_settings_locked(path: &Path, settings: &CliSettings) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    json.push('\n');
    atomic_write_bytes(path, json.as_bytes(), AtomicWriteOptions::durable())
        .map_err(|e| format!("failed to replace settings `{}`: {e}", path.display()))
}

pub fn redact_api_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "(not set)".to_string();
    }
    if trimmed.starts_with("${") && trimmed.ends_with('}') && trimmed.len() >= 4 {
        return trimmed.to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() >= 12 {
        let tail: String = chars.iter().skip(chars.len() - 4).collect();
        format!("****{tail}")
    } else {
        "****".to_string()
    }
}

pub fn base_url_origin_changed(old_url: &str, new_url: &str) -> bool {
    fn origin(url: &str) -> Option<String> {
        let endpoint = elfin_provider::config::canonical_endpoint(url)?;
        let (scheme, authority_path) = endpoint.split_once("://")?;
        Some(format!("{scheme}://{}", authority_path.split('/').next()?))
    }
    !matches!((origin(old_url), origin(new_url)), (Some(old), Some(new)) if old == new)
}

pub fn settings_match_target_scope(
    settings: &CliSettings,
    explicit_provider: Option<ProviderPreset>,
    target_base_url: Option<&str>,
) -> Result<bool, String> {
    let settings_provider = settings
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ProviderPreset::parse)
        .transpose()?;
    let effective_settings_provider = settings_provider.unwrap_or(ProviderPreset::DeepSeek);
    if explicit_provider.is_some_and(|p| p != effective_settings_provider) {
        return Ok(false);
    }
    if let Some(cli_url) = target_base_url.map(str::trim).filter(|s| !s.is_empty()) {
        let effective_settings_url = settings
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| effective_settings_provider.default_base_url());
        if effective_settings_url != cli_url {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn switch_settings_provider(settings: &mut CliSettings, next_preset: ProviderPreset) -> bool {
    let prev_preset = settings
        .provider
        .as_deref()
        .and_then(|p| ProviderPreset::parse(p).ok());
    settings.provider = Some(next_preset.name().to_string());
    if prev_preset != Some(next_preset) {
        settings.api = Some(next_preset.default_api().to_string());
        settings.base_url = Some(next_preset.default_base_url().to_string());
        settings.model = Some(next_preset.default_model().to_string());
        settings.api_key = None;
        settings.api_key_env = None;
        true
    } else {
        if settings.base_url.is_none() {
            settings.base_url = Some(next_preset.default_base_url().to_string());
        }
        if settings.model.is_none() {
            settings.model = Some(next_preset.default_model().to_string());
        }
        false
    }
}

pub fn apply_settings_to_args(args: &mut CliArgs, settings: &CliSettings) -> Result<(), String> {
    if args.spill_dir.is_none() {
        if let Some(raw_spill) = settings
            .spill_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args.spill_dir = Some(raw_spill.to_string());
        }
    }
    if args.mcp_servers.is_empty() && !settings.mcp_servers.is_empty() {
        args.mcp_servers = settings.mcp_servers.clone();
    }
    if args.web_config.is_none() && settings.web.is_some() {
        args.web_config = settings.web.clone();
    }
    if args.skills_config.is_none() && settings.skills.is_some() {
        args.skills_config = settings.skills.clone();
    }
    if !args.permission_mode_explicit {
        if let Some(saved_mode) = settings.permission_mode {
            args.permission_mode = saved_mode;
            args.permission_mode_from_settings = true;
        }
    }

    let mut effective_settings = settings.clone();
    effective_settings.fill_from_active_profile();
    let settings = &effective_settings;

    let explicit_provider = args.provider_explicit.then_some(args.provider);
    if !settings_match_target_scope(settings, explicit_provider, args.base_url.as_deref())? {
        return Ok(());
    }

    let settings_provider = settings
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ProviderPreset::parse)
        .transpose()?;

    let mut provider_changed = false;
    if !args.provider_explicit {
        if let Some(parsed) = settings_provider {
            if parsed != args.provider {
                args.provider = parsed;
                provider_changed = true;
            }
        }
    }

    if args.api.is_none() {
        if let Some(raw_api) = settings.api.as_deref().map(str::trim) {
            if !raw_api.is_empty() {
                validate_api_name(raw_api)?;
                args.api = Some(raw_api.to_string());
            }
        }
    }
    if args.base_url.is_none() {
        if let Some(raw_url) = settings.base_url.as_deref().map(str::trim) {
            if !raw_url.is_empty() {
                args.base_url = Some(raw_url.to_string());
            }
        }
    }
    if !args.model_explicit {
        if let Some(raw_model) = settings.model.as_deref().map(str::trim) {
            if !raw_model.is_empty() {
                args.model = raw_model.to_string();
            } else if provider_changed {
                args.model = args.provider.default_model().to_string();
            }
        } else if provider_changed {
            args.model = args.provider.default_model().to_string();
        }
    }
    if !args.reasoning_explicit {
        if let Some(saved_reasoning) = settings.reasoning {
            args.reasoning = Some(saved_reasoning);
        }
    }
    if args.api_key.is_none() && args.api_key_env.is_none() {
        if let Some(raw_key) = settings
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args.api_key = Some(raw_key.to_string());
        } else if let Some(raw_env) = settings
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args.api_key_env = Some(raw_env.to_string());
        }
    }
    Ok(())
}

pub fn build_live_provider_config(
    settings: &CliSettings,
    existing_aliases: &[String],
    ca_cert_path: Option<&str>,
) -> Result<ProviderPluginConfig, String> {
    build_live_provider_config_with_options(settings, existing_aliases, ca_cert_path, false)
}

pub fn build_live_provider_config_with_options(
    settings: &CliSettings,
    existing_aliases: &[String],
    ca_cert_path: Option<&str>,
    defer_missing_env_key: bool,
) -> Result<ProviderPluginConfig, String> {
    let preset = match settings
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => ProviderPreset::parse(raw)?,
        None => ProviderPreset::DeepSeek,
    };
    let api = match settings
        .api
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            validate_api_name(raw)?;
            raw
        }
        None => preset.default_api(),
    };
    let base_url = settings
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| preset.default_base_url());
    let model = settings
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| preset.default_model());
    let credential =
        resolve_credential(settings.api_key.as_deref(), settings.api_key_env.as_deref())?;
    if let Credential::ExplicitMissingEnv(var) = &credential {
        if !defer_missing_env_key {
            return Err(format!("Missing environment variable ${{{var}}}"));
        }
    }
    let mut val =
        provider_config_for_credential(preset, api, base_url, credential, model, existing_aliases);
    if let Some(ca_cert) = resolve_ca_cert_path(ca_cert_path) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ca_cert_path".to_string(), serde_json::json!(ca_cert));
        }
    }
    serde_json::from_value::<ProviderPluginConfig>(val)
        .map_err(|e| format!("invalid provider settings: {e}"))
}

#[cfg(test)]
mod tests;
