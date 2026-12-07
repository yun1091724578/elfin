use crate::config::{build_provider_config_value, validate_api_name, CliArgs, ProviderPreset};
use elfin_provider::ProviderPluginConfig;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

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
}

pub fn default_settings_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("ELFIN_SETTINGS_PATH") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
    {
        return PathBuf::from(home).join(".elfin").join("settings.json");
    }
    PathBuf::from(".elfin").join("settings.json")
}

pub fn load_settings_sync(path: &Path) -> Result<CliSettings, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<CliSettings>(&raw)
            .map_err(|e| format!("failed to parse settings `{}`: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(CliSettings::default()),
        Err(e) => Err(format!("failed to read settings `{}`: {e}", path.display())),
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.flush()
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

pub fn save_settings_sync(path: &Path, settings: &CliSettings) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir `{}`: {e}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    json.push('\n');

    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    write_private_file(&tmp_path, json.as_bytes()).map_err(|e| {
        format!(
            "failed to write temp settings `{}`: {e}",
            tmp_path.display()
        )
    })?;
    if let Err(_rename_err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(path);
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let write_res = write_private_file(path, json.as_bytes());
            let _ = std::fs::remove_file(&tmp_path);
            write_res.map_err(|we| {
                format!(
                    "failed to save settings `{}`: {e}; fallback write failed: {we}",
                    path.display()
                )
            })?;
        }
    }
    Ok(())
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

pub fn apply_settings_to_args(args: &mut CliArgs, settings: &CliSettings) -> Result<(), String> {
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

    let provider_mismatch =
        args.provider_explicit && settings_provider.is_some_and(|sp| sp != args.provider);
    let base_url_mismatch = args.base_url.as_deref().is_some_and(|cli_url| {
        settings
            .base_url
            .as_deref()
            .is_some_and(|su| su.trim() != cli_url.trim())
    });
    if provider_mismatch || base_url_mismatch {
        return Ok(());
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
    if args.api_key_env.is_none() {
        if let Some(raw_env) = settings.api_key_env.as_deref().map(str::trim) {
            if !raw_env.is_empty() {
                args.api_key_env = Some(raw_env.to_string());
            }
        }
    }
    if args.api_key.is_none() && args.api_key_env.is_none() {
        if let Some(raw_key) = settings.api_key.as_deref().map(str::trim) {
            if !raw_key.is_empty() {
                args.api_key = Some(raw_key.to_string());
            }
        }
    }
    Ok(())
}

pub fn build_live_provider_config(
    settings: &CliSettings,
    existing_aliases: &[String],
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
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|var| format!("${{{var}}}"))
        .or_else(|| {
            settings
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let val = build_provider_config_value(
        preset,
        api,
        base_url,
        api_key.as_deref(),
        model,
        existing_aliases,
    );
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
}
