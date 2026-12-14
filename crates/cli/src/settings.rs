use crate::config::{
    build_provider_config_value, resolve_ca_cert_path, validate_api_name, CliArgs, ProviderPreset,
};
use elfin_fs::{atomic_write_bytes, sidecar_lock_path, AtomicWriteOptions, FileLockGuard};
use elfin_provider::ProviderPluginConfig;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SETTINGS_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<elfin_tools::McpServerConfig>,
}

fn default_home_elfin_dir_from(
    userprofile: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    userprofile
        .filter(|v| !v.is_empty())
        .or_else(|| home.filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|home_dir| home_dir.join(".elfin"))
}

pub fn default_home_elfin_dir() -> Option<PathBuf> {
    let userprofile = std::env::var_os("USERPROFILE");
    let home = std::env::var_os("HOME");
    default_home_elfin_dir_from(userprofile.as_deref(), home.as_deref())
}

fn default_settings_path_from(
    override_path: Option<&str>,
    userprofile: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(trimmed));
    }
    default_home_elfin_dir_from(userprofile, home).map(|dir| dir.join("settings.json"))
}

/// Resolve the default settings file path from `ELFIN_SETTINGS_PATH` or an absolute
/// `USERPROFILE`/`HOME` directory. Returns `None` (fail-closed ephemeral mode) when no explicit
/// path or absolute home directory exists — never falls back to relative CWD `.elfin/settings.json`.
pub fn default_settings_path() -> Option<PathBuf> {
    let override_path = std::env::var("ELFIN_SETTINGS_PATH").ok();
    let userprofile = std::env::var_os("USERPROFILE");
    let home = std::env::var_os("HOME");
    default_settings_path_from(
        override_path.as_deref(),
        userprofile.as_deref(),
        home.as_deref(),
    )
}

pub(crate) fn default_mcp_pins_path_from(
    override_path: Option<&str>,
    userprofile: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(trimmed) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(trimmed));
    }
    default_home_elfin_dir_from(userprofile, home).map(|dir| dir.join("mcp_pins.json"))
}

/// Resolve the default MCP schema pin store path (`~/.elfin/mcp_pins.json` or
/// `ELFIN_MCP_PINS_PATH`) when an absolute home directory exists, enabling cross-restart
/// anti-rug-pull pinning by default without ever falling back to relative CWD.
pub fn default_mcp_pins_path() -> Option<PathBuf> {
    let override_path = std::env::var("ELFIN_MCP_PINS_PATH").ok();
    let userprofile = std::env::var_os("USERPROFILE");
    let home = std::env::var_os("HOME");
    default_mcp_pins_path_from(
        override_path.as_deref(),
        userprofile.as_deref(),
        home.as_deref(),
    )
}

/// Reject host-state paths (`pin_store_path`, `settings_path`, `trust_path`) that resolve inside
/// `workspace_root` (including via symlinks or relative paths) so an untrusted workspace cannot
/// spoof or overwrite host-owned security state.
pub fn validate_host_state_path_outside_workspace(
    label: &str,
    state_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    if let Some(ws) = workspace_root {
        if elfin_fs::is_path_inside_root(ws, state_path) {
            return Err(format!(
                "host state `{label}` path `{}` must not resolve inside workspace `{}`",
                state_path.display(),
                ws.display()
            ));
        }
    }
    Ok(())
}

pub fn load_settings_sync(path: &Path) -> Result<CliSettings, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<CliSettings>(&raw)
            .map_err(|e| format!("failed to parse settings `{}`: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(CliSettings::default()),
        Err(e) => Err(format!("failed to read settings `{}`: {e}", path.display())),
    }
}

pub fn save_settings_sync(path: &Path, settings: &CliSettings) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    json.push('\n');

    let lock_path = sidecar_lock_path(path);
    let _lock = FileLockGuard::acquire_blocking(&lock_path, SETTINGS_LOCK_TIMEOUT, || false)
        .map_err(|e| format!("failed to lock settings `{}`: {e}", path.display()))?;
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
        let head: String = chars.iter().take(5).collect();
        let tail: String = chars.iter().skip(chars.len() - 4).collect();
        format!("{head}...{tail}")
    } else {
        "****".to_string()
    }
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
    let api_key = settings
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            settings
                .api_key_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|var| format!("${{{var}}}"))
        });

    let mut val = build_provider_config_value(
        preset,
        api,
        base_url,
        api_key.as_deref(),
        model,
        existing_aliases,
    );
    if let Some(ca_cert) = resolve_ca_cert_path(ca_cert_path) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ca_cert_path".to_string(), serde_json::json!(ca_cert));
        }
    }
    serde_json::from_value::<ProviderPluginConfig>(val)
        .map_err(|e| format!("invalid provider settings: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_api_key_masks_secrets_and_preserves_env_placeholders() {
        assert_eq!(redact_api_key(""), "(not set)");
        assert_eq!(redact_api_key("   "), "(not set)");
        assert_eq!(redact_api_key("${DEEPSEEK_API_KEY}"), "${DEEPSEEK_API_KEY}");
        assert_eq!(redact_api_key("short"), "****");
        assert_eq!(redact_api_key("sk-1234567890abcd"), "sk-12...abcd");
    }

    #[test]
    fn save_and_load_settings_round_trip_and_apply_precedence() {
        let dir = std::env::temp_dir().join(format!("elfin_settings_test_{}", std::process::id()));
        let path = dir.join("settings.json");
        let saved = CliSettings {
            provider: Some("openai".to_string()),
            api: Some("openai-completions".to_string()),
            base_url: Some("https://proxy.example.com/v1".to_string()),
            api_key: Some("sk-test-secret-987654".to_string()),
            api_key_env: None,
            model: Some("gpt-4.1-mini".to_string()),
            ..Default::default()
        };
        save_settings_sync(&path, &saved).expect("save settings");
        let loaded = load_settings_sync(&path).expect("load settings");
        assert_eq!(loaded, saved);

        // Settings apply when CLI flags are omitted.
        let mut args = CliArgs::default();
        apply_settings_to_args(&mut args, &loaded).expect("apply settings");
        assert_eq!(args.provider, ProviderPreset::OpenAi);
        assert_eq!(args.api.as_deref(), Some("openai-completions"));
        assert_eq!(
            args.base_url.as_deref(),
            Some("https://proxy.example.com/v1")
        );
        assert_eq!(args.api_key.as_deref(), Some("sk-test-secret-987654"));
        assert_eq!(args.model, "gpt-4.1-mini");

        // Explicit CLI flags win over settings.json.
        let crate::config::CliParseOutcome::Run(mut cli_args) = CliArgs::parse_from([
            "--provider".into(),
            "deepseek".into(),
            "--base-url".into(),
            "https://cli.override/v1".into(),
            "--model".into(),
            "deepseek-flash".into(),
        ])
        .expect("parse args") else {
            panic!("expected Run outcome");
        };
        apply_settings_to_args(&mut cli_args, &loaded).expect("apply settings");
        assert_eq!(cli_args.provider, ProviderPreset::DeepSeek);
        assert_eq!(
            cli_args.base_url.as_deref(),
            Some("https://cli.override/v1")
        );
        assert_eq!(cli_args.model, "deepseek-flash");
        assert_eq!(cli_args.api_key, None);
        assert_eq!(cli_args.api, None);

        // Switching only `--provider deepseek` without `--base-url` must NOT leak OpenAI key/url/api.
        let crate::config::CliParseOutcome::Run(mut switch_args) =
            CliArgs::parse_from(["--provider".into(), "deepseek".into()]).expect("parse args")
        else {
            panic!("expected Run outcome");
        };
        apply_settings_to_args(&mut switch_args, &loaded).expect("apply settings");
        assert_eq!(switch_args.provider, ProviderPreset::DeepSeek);
        assert_eq!(switch_args.base_url, None);
        assert_eq!(switch_args.api_key, None);
        assert_eq!(switch_args.api, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_scope_prevents_provider_base_url_mismatch_and_sparse_key_leak() {
        // #1: Saved non-default provider + CLI --base-url mismatch must not mutate args.provider.
        let saved_openai = CliSettings {
            provider: Some("openai".to_string()),
            model: Some("gpt-4o".to_string()),
            ..Default::default()
        };
        let crate::config::CliParseOutcome::Run(mut args) =
            CliArgs::parse_from(["--base-url".into(), "https://other.example/v1".into()])
                .expect("parse args")
        else {
            panic!("expected Run outcome");
        };
        apply_settings_to_args(&mut args, &saved_openai).expect("apply settings");
        assert_eq!(args.provider, ProviderPreset::DeepSeek);
        assert_eq!(args.model, ProviderPreset::DeepSeek.default_model());

        // #13: Sparse settings (provider=None, base_url=None) must NOT leak key to custom --base-url or --provider.
        let sparse = CliSettings {
            api_key: Some("sk-sparse-secret".to_string()),
            ..Default::default()
        };
        let crate::config::CliParseOutcome::Run(mut custom_url_args) =
            CliArgs::parse_from(["--base-url".into(), "https://custom.example/v1".into()])
                .expect("parse args")
        else {
            panic!("expected Run outcome");
        };
        apply_settings_to_args(&mut custom_url_args, &sparse).expect("apply settings");
        assert_eq!(custom_url_args.api_key, None);

        let crate::config::CliParseOutcome::Run(mut openai_args) =
            CliArgs::parse_from(["--provider".into(), "openai".into()]).expect("parse args")
        else {
            panic!("expected Run outcome");
        };
        apply_settings_to_args(&mut openai_args, &sparse).expect("apply settings");
        assert_eq!(openai_args.api_key, None);

        // Matching default scope DOES receive sparse key.
        let mut default_args = CliArgs::default();
        apply_settings_to_args(&mut default_args, &sparse).expect("apply settings");
        assert_eq!(default_args.api_key.as_deref(), Some("sk-sparse-secret"));
    }

    #[test]
    fn explicit_api_key_beats_saved_api_key_env() {
        // #7: Explicit --api-key overrides saved api_key_env and wins in build_provider_config.
        let saved = CliSettings {
            api_key_env: Some("MISSING_ENV_FOR_TEST".to_string()),
            ..Default::default()
        };
        let crate::config::CliParseOutcome::Run(mut args) =
            CliArgs::parse_from(["--api-key".into(), "sk-explicit-123".into()])
                .expect("parse args")
        else {
            panic!("expected Run outcome");
        };
        apply_settings_to_args(&mut args, &saved).expect("apply settings");
        assert_eq!(args.api_key.as_deref(), Some("sk-explicit-123"));
        assert_eq!(args.api_key_env, None);
        assert_eq!(crate::config::required_api_key_env(&args), None);
        let cfg = crate::config::build_provider_config(&args);
        assert_eq!(
            cfg["providers"]["deepseek"]["api_key"].as_str(),
            Some("sk-explicit-123")
        );
    }

    #[test]
    fn switch_settings_provider_resets_stale_fields_on_change() {
        // #10
        let mut s = CliSettings {
            provider: Some("openai".to_string()),
            api: Some("openai-responses".to_string()),
            base_url: Some("https://proxy.example/v1".to_string()),
            api_key: Some("sk-openai-key".to_string()),
            api_key_env: Some("OPENAI_API_KEY".to_string()),
            model: Some("gpt-4o".to_string()),
            ..Default::default()
        };
        assert!(!switch_settings_provider(&mut s, ProviderPreset::OpenAi));
        assert_eq!(s.api_key.as_deref(), Some("sk-openai-key"));

        assert!(switch_settings_provider(&mut s, ProviderPreset::Anthropic));
        assert_eq!(s.provider.as_deref(), Some("anthropic"));
        assert_eq!(
            s.api.as_deref(),
            Some(ProviderPreset::Anthropic.default_api())
        );
        assert_eq!(
            s.base_url.as_deref(),
            Some(ProviderPreset::Anthropic.default_base_url())
        );
        assert_eq!(
            s.model.as_deref(),
            Some(ProviderPreset::Anthropic.default_model())
        );
        assert_eq!(s.api_key, None);
        assert_eq!(s.api_key_env, None);
    }

    #[test]
    fn save_settings_sync_never_deletes_target_when_replace_fails() {
        // #11
        let dir =
            std::env::temp_dir().join(format!("elfin_settings_atomic_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blocker_dir = dir.join("settings.json");
        std::fs::create_dir_all(&blocker_dir).expect("create dir blocker");

        let err = save_settings_sync(&blocker_dir, &CliSettings::default())
            .expect_err("replacing directory must fail");
        assert!(err.contains("failed to replace settings"), "{err}");
        assert!(
            blocker_dir.is_dir(),
            "target must not be deleted on failure"
        );

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_settings_path_fails_closed_without_absolute_home_or_override() {
        assert_eq!(default_settings_path_from(None, None, None), None);
        assert_eq!(
            default_settings_path_from(Some("   "), Some(OsStr::new("")), Some(OsStr::new(""))),
            None
        );
        // Relative HOME/USERPROFILE must NEVER fall back to CWD `.elfin/settings.json`.
        assert_eq!(
            default_settings_path_from(None, Some(OsStr::new(".")), Some(OsStr::new("./home"))),
            None
        );

        let abs_home = std::env::temp_dir();
        assert_eq!(
            default_settings_path_from(None, Some(abs_home.as_os_str()), None),
            Some(abs_home.join(".elfin").join("settings.json"))
        );
        assert_eq!(
            default_settings_path_from(Some("/explicit/settings.json"), None, None),
            Some(PathBuf::from("/explicit/settings.json"))
        );
    }

    #[test]
    fn n6_default_mcp_pins_path_and_workspace_boundary_validation() {
        assert_eq!(default_mcp_pins_path_from(None, None, None), None);
        assert_eq!(
            default_mcp_pins_path_from(None, Some(OsStr::new(".")), Some(OsStr::new("./home"))),
            None
        );

        let abs_home = std::env::temp_dir();
        assert_eq!(
            default_mcp_pins_path_from(None, Some(abs_home.as_os_str()), None),
            Some(abs_home.join(".elfin").join("mcp_pins.json"))
        );
        assert_eq!(
            default_mcp_pins_path_from(Some(" /custom/pins.json "), None, None),
            Some(PathBuf::from("/custom/pins.json"))
        );

        let root = std::env::temp_dir().join(format!("elfin_n6_boundary_{}", std::process::id()));
        let ws = root.join("repo");
        let outside = root.join("home_elfin");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        assert!(validate_host_state_path_outside_workspace(
            "pin_store_path",
            &ws.join("mcp_pins.json"),
            Some(&ws),
        )
        .is_err());
        assert!(validate_host_state_path_outside_workspace(
            "settings_path",
            &ws.join(".elfin").join("settings.json"),
            Some(&ws),
        )
        .is_err());
        assert!(validate_host_state_path_outside_workspace(
            "trust_path",
            &outside.join("trust.json"),
            Some(&ws),
        )
        .is_ok());
        assert!(validate_host_state_path_outside_workspace(
            "pin_store_path",
            &outside.join("mcp_pins.json"),
            None,
        )
        .is_ok());

        let _ = std::fs::remove_dir_all(&root);
    }
}
