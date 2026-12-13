use crate::config::{build_provider_config_value, validate_api_name, CliArgs, ProviderPreset};
use elfin_provider::ProviderPluginConfig;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

pub fn load_settings_sync(path: &Path) -> Result<CliSettings, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<CliSettings>(&raw)
            .map_err(|e| format!("failed to parse settings `{}`: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(CliSettings::default()),
        Err(e) => Err(format!("failed to read settings `{}`: {e}", path.display())),
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

pub fn save_settings_sync(path: &Path, settings: &CliSettings) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir `{}`: {e}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    json.push('\n');

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings"),
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);
    if let Err(e) = write_private_file(&tmp_path, json.as_bytes()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp settings `{}`: {e}",
            tmp_path.display()
        ));
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to replace settings `{}`: {e}",
            path.display()
        ));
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

/// Canonical-path workspace trust registry persisted at `~/.elfin/trust.json` (`0o600` on Unix,
/// atomic write+rename). Fail-closed when no trust file exists or cannot be parsed.
pub mod trust {
    use super::{default_home_elfin_dir, write_private_file, TMP_SEQ};
    use serde::{Deserialize, Serialize};
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct WorkspaceTrustStore {
        pub version: u32,
        #[serde(default)]
        pub trusted_paths: Vec<String>,
    }

    impl Default for WorkspaceTrustStore {
        fn default() -> Self {
            Self {
                version: 1,
                trusted_paths: Vec::new(),
            }
        }
    }

    pub fn default_trust_path() -> Option<PathBuf> {
        if let Ok(override_path) = std::env::var("ELFIN_TRUST_PATH") {
            let trimmed = override_path.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
        default_home_elfin_dir().map(|dir| dir.join("trust.json"))
    }

    /// Canonicalize a workspace path on disk and strip Windows `\\?\` verbatim prefixes so
    /// canonical keys stay stable and portable across tools and `PermissionPlugin`.
    pub fn canonicalize_workspace_path(workspace: &Path) -> Result<String, String> {
        let canonical = std::fs::canonicalize(workspace)
            .map_err(|e| format!("canonicalize workspace `{}`: {e}", workspace.display()))?;
        Ok(strip_verbatim_prefix(&canonical))
    }

    pub(crate) fn strip_verbatim_prefix(path: &Path) -> String {
        let raw = path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            raw.into_owned()
        }
    }

    fn normalize_trust_key(raw: &str) -> String {
        let trimmed = raw.trim().replace('\\', "/");
        if trimmed.len() > 1 {
            trimmed.trim_end_matches('/').to_string()
        } else {
            trimmed
        }
    }

    pub fn load_trust_store_sync(path: &Path) -> Result<WorkspaceTrustStore, String> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<WorkspaceTrustStore>(&raw)
                .map_err(|e| format!("failed to parse trust store `{}`: {e}", path.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(WorkspaceTrustStore::default()),
            Err(e) => Err(format!(
                "failed to read trust store `{}`: {e}",
                path.display()
            )),
        }
    }

    pub fn save_trust_store_sync(path: &Path, store: &WorkspaceTrustStore) -> Result<(), String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir `{}`: {e}", parent.display()))?;
        }
        let mut json = serde_json::to_string_pretty(store)
            .map_err(|e| format!("failed to serialize trust store: {e}"))?;
        json.push('\n');

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("trust"),
            std::process::id(),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        if let Err(e) = write_private_file(&tmp_path, json.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write temp trust store `{}`: {e}",
                tmp_path.display()
            ));
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to replace trust store `{}`: {e}",
                path.display()
            ));
        }
        Ok(())
    }

    pub fn is_workspace_trusted_in_store(store: &WorkspaceTrustStore, workspace: &Path) -> bool {
        let Ok(canon) = canonicalize_workspace_path(workspace) else {
            return false;
        };
        let target = normalize_trust_key(&canon);
        store.trusted_paths.iter().any(|entry| {
            let norm = normalize_trust_key(entry);
            #[cfg(windows)]
            {
                norm.eq_ignore_ascii_case(&target)
            }
            #[cfg(not(windows))]
            {
                norm == target
            }
        })
    }

    pub fn is_workspace_trusted_sync(trust_path: Option<&Path>, workspace: &Path) -> bool {
        let Some(path) = trust_path else {
            return false;
        };
        let Ok(store) = load_trust_store_sync(path) else {
            return false;
        };
        is_workspace_trusted_in_store(&store, workspace)
    }

    pub fn trust_workspace_sync(trust_path: &Path, workspace: &Path) -> Result<String, String> {
        let canon = canonicalize_workspace_path(workspace)?;
        let mut store = load_trust_store_sync(trust_path)?;
        if !is_workspace_trusted_in_store(&store, workspace) {
            store.trusted_paths.push(canon.clone());
            store.trusted_paths.sort();
            store.trusted_paths.dedup();
            save_trust_store_sync(trust_path, &store)?;
        }
        Ok(canon)
    }

    pub fn untrust_workspace_sync(trust_path: &Path, workspace: &Path) -> Result<bool, String> {
        let canon = canonicalize_workspace_path(workspace)?;
        let target = normalize_trust_key(&canon);
        let mut store = load_trust_store_sync(trust_path)?;
        let before = store.trusted_paths.len();
        store.trusted_paths.retain(|entry| {
            let norm = normalize_trust_key(entry);
            #[cfg(windows)]
            {
                !norm.eq_ignore_ascii_case(&target)
            }
            #[cfg(not(windows))]
            {
                norm != target
            }
        });
        let removed = store.trusted_paths.len() != before;
        if removed {
            save_trust_store_sync(trust_path, &store)?;
        }
        Ok(removed)
    }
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
    fn workspace_trust_store_canonicalizes_persists_and_fails_closed() {
        let root = std::env::temp_dir().join(format!(
            "elfin_trust_test_{}_{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = root.join("repo");
        let trust_file = root.join("trust.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&ws).expect("create repo dir");

        // Fail-closed when trust_path is None or file doesn't exist yet.
        assert!(!trust::is_workspace_trusted_sync(None, &ws));
        assert!(!trust::is_workspace_trusted_sync(Some(&trust_file), &ws));

        let canon = trust::trust_workspace_sync(&trust_file, &ws).expect("trust workspace");
        assert!(
            !canon.starts_with(r"\\?\"),
            "must strip verbatim prefix: {canon}"
        );
        assert!(trust::is_workspace_trusted_sync(Some(&trust_file), &ws));

        // Relative / non-normalized path to the same workspace still matches canonical entry.
        let dot_ws = ws.join(".");
        assert!(trust::is_workspace_trusted_sync(Some(&trust_file), &dot_ws));

        // Corrupt trust file must fail closed.
        let bad_file = root.join("corrupt.json");
        std::fs::write(&bad_file, "{not json").expect("write corrupt");
        assert!(!trust::is_workspace_trusted_sync(Some(&bad_file), &ws));

        assert!(trust::untrust_workspace_sync(&trust_file, &ws).expect("untrust"));
        assert!(!trust::is_workspace_trusted_sync(Some(&trust_file), &ws));

        let _ = std::fs::remove_dir_all(&root);
    }
}
