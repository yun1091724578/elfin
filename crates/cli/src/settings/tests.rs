use super::*;

#[test]
fn redact_api_key_masks_secrets_and_preserves_env_placeholders() {
    assert_eq!(redact_api_key(""), "(not set)");
    assert_eq!(redact_api_key("   "), "(not set)");
    assert_eq!(redact_api_key("${DEEPSEEK_API_KEY}"), "${DEEPSEEK_API_KEY}");
    assert_eq!(redact_api_key("short"), "****");
    assert_eq!(redact_api_key("sk-1234567890abcd"), "****abcd");
    assert!(!redact_api_key("sk-1234567890abcd").contains("sk-12"));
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
        CliArgs::parse_from(["--api-key".into(), "sk-explicit-123".into()]).expect("parse args")
    else {
        panic!("expected Run outcome");
    };
    apply_settings_to_args(&mut args, &saved).expect("apply settings");
    assert_eq!(args.api_key.as_deref(), Some("sk-explicit-123"));
    assert_eq!(args.api_key_env, None);
    assert_eq!(crate::config::required_api_key_env(&args), None);
    let cfg = crate::provider_config::build_provider_config(&args);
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
    assert_eq!(default_settings_path_from(None, None), None);
    assert_eq!(
        default_settings_path_from(Some("   "), Some(PathBuf::from(""))),
        None
    );
    // Relative HOME/USERPROFILE must NEVER fall back to CWD `.elfin/settings.json`.
    assert_eq!(
        default_settings_path_from(None, Some(PathBuf::from("."))),
        None
    );
    assert_eq!(
        default_settings_path_from(None, Some(PathBuf::from("./home"))),
        None
    );

    let abs_home = std::env::temp_dir();
    assert_eq!(
        default_settings_path_from(None, Some(abs_home.clone())),
        Some(abs_home.join(".elfin").join("settings.json"))
    );
    assert_eq!(
        default_settings_path_from(Some("/explicit/settings.json"), None),
        Some(PathBuf::from("/explicit/settings.json"))
    );
}

#[test]
fn n6_default_mcp_pins_path_and_workspace_boundary_validation() {
    assert_eq!(default_mcp_pins_path_from(None, None), None);
    assert_eq!(
        default_mcp_pins_path_from(None, Some(PathBuf::from("./home"))),
        None
    );

    let abs_home = std::env::temp_dir();
    assert_eq!(
        default_mcp_pins_path_from(None, Some(abs_home.clone())),
        Some(abs_home.join(".elfin").join("mcp_pins.json"))
    );
    assert_eq!(
        default_mcp_pins_path_from(Some(" /custom/pins.json "), None),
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

#[test]
fn model_profiles_preserve_existing_relay_and_roundtrip_permission_mode() {
    let mut settings = CliSettings {
        provider: Some("deepseek".to_string()),
        base_url: Some("http://relay.local:3000/v1".to_string()),
        api_key: Some("sk-relay-123".to_string()),
        model: Some("deepseek-v4.1-flash".to_string()),
        permission_mode: Some(elfin_ir::PermissionMode::BypassPermissions),
        ..Default::default()
    };

    // Adding a second profile automatically preserves the existing flat relay profile.
    settings.upsert_profile(
        "claude".to_string(),
        ModelProfile {
            provider: Some("anthropic".to_string()),
            api: Some("anthropic-messages".to_string()),
            base_url: Some("https://api.anthropic.com/v1".to_string()),
            api_key: Some("sk-ant-999".to_string()),
            api_key_env: None,
            model: Some("claude-sonnet-4-5".to_string()),
            reasoning: None,
        },
        true,
    );
    assert_eq!(settings.active_profile.as_deref(), Some("claude"));
    assert_eq!(settings.provider.as_deref(), Some("anthropic"));
    assert_eq!(settings.model.as_deref(), Some("claude-sonnet-4-5"));
    assert!(settings.profiles.contains_key("deepseek"));
    assert_eq!(
        settings.profiles["deepseek"].base_url.as_deref(),
        Some("http://relay.local:3000/v1")
    );

    // Switching back restores the exact DeepSeek relay URL & key intact.
    settings.apply_profile("deepseek").expect("switch back");
    assert_eq!(settings.active_profile.as_deref(), Some("deepseek"));
    assert_eq!(
        settings.base_url.as_deref(),
        Some("http://relay.local:3000/v1")
    );
    assert_eq!(settings.api_key.as_deref(), Some("sk-relay-123"));

    // Persisted permission_mode applies unless explicitly overridden by CLI flags.
    let mut args = CliArgs::default();
    apply_settings_to_args(&mut args, &settings).expect("apply settings");
    assert_eq!(
        args.permission_mode,
        elfin_ir::PermissionMode::BypassPermissions
    );

    let mut explicit_args = CliArgs {
        permission_mode: elfin_ir::PermissionMode::AcceptEdits,
        permission_mode_explicit: true,
        ..Default::default()
    };
    apply_settings_to_args(&mut explicit_args, &settings).expect("apply settings");
    assert_eq!(
        explicit_args.permission_mode,
        elfin_ir::PermissionMode::AcceptEdits
    );
}
