#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Minimal Corin CLI/TUI plugin (`cli@1`) and binary entry point for `elfin`.

pub mod access;
pub mod app;
pub mod catalog;
pub mod commands;
pub mod config;
mod credentials;
pub mod editor;
mod evidence;
pub mod fold;
pub mod help;
pub mod io;
pub mod markdown;
pub mod plugin;
pub mod prompt;
mod provider_config;
pub mod render;
pub mod sandbox;
pub mod sandbox_command;
pub mod service;
pub mod session_ux;
pub mod settings;
pub mod skills;
mod status_line;
pub mod tool_display;
pub mod trust;
mod ui_text;
pub mod web;

pub use app::{bootstrap_app, bootstrap_app_with_cancel, bootstrap_app_with_trust};
pub use config::{
    cli_help_text, has_configured_api_key, required_api_key_env, resolve_ca_cert_path,
    resolve_ca_cert_with_source, resolve_ca_cert_with_source_from, CaCertSource, CliArgs,
    CliParseOutcome, CliPluginConfig, ProviderPreset, ResolvedUiMode, UiMode,
};
pub use editor::restore_terminal_state;
pub use io::{StdTerminalIo, TerminalApprovalProvider, TerminalIo};
pub use plugin::CliPlugin;
pub use prompt::{
    build_dynamic_workspace_system_prompt, build_dynamic_workspace_system_prompt_with_hints,
    build_dynamic_workspace_system_prompt_with_read_dirs,
    build_dynamic_workspace_system_prompt_with_trust, build_root_project_guidance_block,
    escape_project_instruction_tags, workspace_has_project_guidance_file,
};
pub use provider_config::{
    build_provider_config, build_provider_config_value, build_provider_config_with_options,
};
pub use render::{HeaderState, TurnStats};
pub use service::{
    CliRunSummary, CliService, PermissionMode, ProviderConfigUpdater, ShellToggleFn, WebToggleFn,
    CLI_SERVICE_KEY,
};
pub use settings::{
    apply_settings_to_args, base_url_origin_changed, build_live_provider_config,
    build_live_provider_config_with_options, default_home_elfin_dir, default_mcp_pins_path,
    default_settings_path, load_settings_sync, redact_api_key, save_settings_sync,
    settings_match_target_scope, switch_settings_provider, update_settings_sync,
    validate_host_state_path_outside_workspace, CliSettings, ModelProfile, ProjectAccessSettings,
    SettingsPatch,
};
