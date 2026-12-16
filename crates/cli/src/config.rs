use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fmt;

pub const DEFAULT_SESSION_ID: &str = "default";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiMode {
    #[default]
    Auto,
    Tui,
    Cli,
    Headless,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedUiMode {
    Tui,
    Cli,
    Json,
}

impl fmt::Display for ResolvedUiMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tui => f.write_str("tui"),
            Self::Cli => f.write_str("cli"),
            Self::Json => f.write_str("json"),
        }
    }
}

pub fn resolve_ui_mode(
    mode: UiMode,
    is_tty: bool,
    has_prompts: bool,
    json_output: bool,
) -> ResolvedUiMode {
    if json_output {
        return ResolvedUiMode::Json;
    }
    match mode {
        UiMode::Tui => ResolvedUiMode::Tui,
        UiMode::Cli | UiMode::Headless => ResolvedUiMode::Cli,
        UiMode::Auto => {
            if is_tty && !has_prompts {
                ResolvedUiMode::Tui
            } else {
                ResolvedUiMode::Cli
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CliPluginConfig {
    pub mode: UiMode,
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<elfin_ir::ReasoningSetting>,
    pub session_id: String,
    pub show_thinking: bool,
    pub show_metrics: bool,
    pub color: bool,
    pub json_output: bool,
    pub workspace_label: Option<String>,
    pub isolated_tools: bool,
    pub sandboxed: bool,
    pub sandbox_status: elfin_ir::SandboxStatusReport,
    pub sandbox_proxy_summary: Option<String>,
    pub commit_expected: bool,
    pub read_only: bool,
    pub access_profile: elfin_ir::AccessProfile,
    pub settings_path: Option<String>,
    pub provider: Option<String>,
    pub api: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub ca_cert_path: Option<String>,
    pub continue_latest: bool,
    pub resume_picker: bool,
}

impl Default for CliPluginConfig {
    fn default() -> Self {
        Self {
            mode: UiMode::Auto,
            model: None,
            reasoning: None,
            session_id: DEFAULT_SESSION_ID.to_string(),
            show_thinking: false,
            show_metrics: true,
            color: true,
            json_output: false,
            workspace_label: None,
            isolated_tools: false,
            sandboxed: false,
            sandbox_status: elfin_ir::SandboxStatusReport::unconfined(),
            sandbox_proxy_summary: None,
            commit_expected: false,
            read_only: false,
            access_profile: elfin_ir::AccessProfile::Standard,
            settings_path: None,
            provider: None,
            api: None,
            base_url: None,
            api_key_env: None,
            ca_cert_path: None,
            continue_latest: false,
            resume_picker: false,
        }
    }
}

pub fn validate_cli_config(cfg: &CliPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg.session_id.trim().is_empty() {
        issues.push("session_id must not be empty".to_string());
    }
    if let Some(model) = &cfg.model {
        if model.trim().is_empty() {
            issues.push("model must not be empty when specified".to_string());
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

pub use crate::help::cli_config_schema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProviderPreset {
    #[default]
    DeepSeek,
    OpenAi,
    Anthropic,
    OpenRouter,
    Moonshot,
    /// Any additional provider declared in `catalog/models.json`.
    Catalog(&'static str),
}

impl ProviderPreset {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if let Some(spec) = crate::catalog::lookup_provider_preset(raw) {
            return Ok(match spec.name.as_str() {
                "deepseek" => Self::DeepSeek,
                "openai" => Self::OpenAi,
                "anthropic" => Self::Anthropic,
                "openrouter" => Self::OpenRouter,
                "moonshot" => Self::Moonshot,
                other => Self::Catalog(other),
            });
        }
        let allowed: Vec<&str> = crate::catalog::all_provider_presets()
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        Err(format!(
            "unknown provider `{}` (expected {})",
            raw.trim().to_ascii_lowercase(),
            allowed.join(", ")
        ))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::OpenRouter => "openrouter",
            Self::Moonshot => "moonshot",
            Self::Catalog(name) => name,
        }
    }

    fn spec(self) -> Option<&'static crate::catalog::ProviderPresetSpec> {
        crate::catalog::lookup_provider_preset(self.name())
    }

    pub fn default_api(self) -> &'static str {
        self.spec()
            .map(|p| p.default_api.as_str())
            .unwrap_or("openai-completions")
    }

    pub fn default_base_url(self) -> &'static str {
        self.spec()
            .map(|p| p.default_base_url.as_str())
            .unwrap_or("")
    }

    pub fn default_model(self) -> &'static str {
        self.spec().map(|p| p.default_model.as_str()).unwrap_or("")
    }

    pub fn default_api_key_env(self) -> &'static str {
        self.spec()
            .map(|p| p.default_api_key_env.as_str())
            .unwrap_or("")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CliArgs {
    /// Trusted executable implementing the Unix proxy bridge for embedded hosts.
    /// Supplied only by the host, never parsed from project or user settings.
    pub proxy_bridge_binary: Option<std::path::PathBuf>,
    pub mode: UiMode,
    pub json_output: bool,
    pub color: bool,
    pub show_thinking: bool,
    pub show_metrics: bool,
    pub provider: ProviderPreset,
    pub api: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub api_key_env: Option<String>,
    pub api_key_explicit: bool,
    pub ca_cert_path: Option<String>,
    pub settings_path: Option<String>,
    pub model: String,
    pub reasoning: Option<elfin_ir::ReasoningSetting>,
    pub reasoning_explicit: bool,
    pub provider_explicit: bool,
    pub model_explicit: bool,
    pub system_prompt: String,
    pub system_explicit: bool,
    pub workspace: Option<String>,
    pub extra_read_dirs: Vec<String>,
    pub extra_write_dirs: Vec<String>,
    pub isolate_tools: bool,
    pub sandbox_root: Option<String>,
    pub sandbox_mode: elfin_ir::SandboxModeKind,
    pub sandbox_mode_explicit: bool,
    pub sandbox_network: elfin_ir::SandboxNetworkMode,
    pub sandbox_memory_bytes: usize,
    pub sandbox_max_procs: u32,
    pub sandbox_allow_domains: Vec<String>,
    pub sandbox_allow_presets: Vec<String>,
    pub sandbox_credentials: Vec<String>,
    pub sandbox_allow_advisory_proxy: bool,
    pub enable_shell: bool,
    pub no_shell_explicit: bool,
    pub commit_base: Option<String>,
    pub read_only: bool,
    pub read_only_explicit: bool,
    pub access_profile: Option<elfin_ir::AccessProfile>,
    pub permission_mode: elfin_ir::PermissionMode,
    pub permission_mode_explicit: bool,
    pub audit_log_path: Option<String>,
    pub no_audit_log: bool,
    pub session_dir: Option<String>,
    pub ephemeral_session: bool,
    pub session_id: String,
    pub session_id_explicit: bool,
    pub repair_session: bool,
    pub import_legacy_session: Option<String>,
    pub resume: bool,
    pub resume_picker: bool,
    pub continue_latest: bool,
    pub max_turns: Option<u32>,
    pub max_tool_calls: Option<u32>,
    pub max_wall_time_ms: Option<u64>,
    pub max_cost_usd: Option<f64>,
    pub spill_dir: Option<String>,
    pub trace_jsonl: Option<String>,
    pub mcp_servers: Vec<elfin_tools::McpServerConfig>,
    pub no_web: bool,
    pub web_config: Option<elfin_web::WebPluginConfig>,
    pub prompts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CliParseOutcome {
    Run(Box<CliArgs>),
    Help(String),
    Version(String),
    InitSandbox(String),
    EnableSandboxLoopback {
        workspace: std::path::PathBuf,
    },
    CleanupSandboxAcls {
        workspace: std::path::PathBuf,
    },
    InternalProxyBridge {
        unix_socket: std::path::PathBuf,
        program: std::ffi::OsString,
        args: Vec<std::ffi::OsString>,
    },
    McpRepin {
        server: String,
    },
    SandboxCommand(crate::sandbox_command::SandboxCommand),
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            proxy_bridge_binary: None,
            mode: UiMode::Auto,
            json_output: false,
            color: true,
            show_thinking: false,
            show_metrics: true,
            provider: ProviderPreset::DeepSeek,
            api: None,
            base_url: None,
            api_key: None,
            api_key_env: None,
            api_key_explicit: false,
            ca_cert_path: None,
            settings_path: None,
            model: ProviderPreset::DeepSeek.default_model().to_string(),
            reasoning: None,
            reasoning_explicit: false,
            provider_explicit: false,
            model_explicit: false,
            system_prompt: "You are elfin, a concise AI coding agent. Use the mounted workspace tools to inspect files before answering questions about the repository.".to_string(),
            system_explicit: false,
            workspace: Some(".".to_string()),
            extra_read_dirs: Vec::new(),
            extra_write_dirs: Vec::new(),
            isolate_tools: false,
            sandbox_root: None,
            sandbox_mode: elfin_ir::SandboxModeKind::InPlaceWorkspace,
            sandbox_mode_explicit: false,
            sandbox_network: elfin_ir::SandboxNetworkMode::Disabled,
            sandbox_memory_bytes: elfin_sandbox::DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
            sandbox_max_procs: elfin_sandbox::DEFAULT_INPLACE_MAX_PROCESSES,
            sandbox_allow_domains: Vec::new(),
            sandbox_allow_presets: Vec::new(),
            sandbox_credentials: Vec::new(),
            sandbox_allow_advisory_proxy: false,
            enable_shell: true,
            no_shell_explicit: false,
            commit_base: None,
            read_only: false,
            read_only_explicit: false,
            access_profile: None,
            permission_mode: elfin_ir::PermissionMode::Auto,
            permission_mode_explicit: false,
            audit_log_path: None,
            no_audit_log: false,
            session_dir: None,
            ephemeral_session: false,
            session_id: DEFAULT_SESSION_ID.to_string(),
            session_id_explicit: false,
            repair_session: false,
            import_legacy_session: None,
            resume: false,
            resume_picker: false,
            continue_latest: false,
            max_turns: None,
            max_tool_calls: None,
            max_wall_time_ms: None,
            max_cost_usd: None,
            spill_dir: None,
            trace_jsonl: None,
            mcp_servers: Vec::new(),
            no_web: false,
            web_config: None,
            prompts: Vec::new(),
        }
    }
}

pub use crate::help::cli_help_text;

fn next_flag_value<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("option `{flag}` requires a value"))
}

fn next_non_empty_flag<I: Iterator<Item = String>>(
    iter: &mut I,
    flag: &str,
) -> Result<String, String> {
    let val = next_flag_value(iter, flag)?;
    if val.trim().is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    Ok(val)
}

fn next_positive_u32<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<u32, String> {
    let raw = next_flag_value(iter, flag)?;
    let n = raw
        .parse::<u32>()
        .map_err(|_| format!("invalid `{flag}` `{raw}`"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

pub fn validate_api_name(raw: &str) -> Result<(), String> {
    match raw {
        "openai-completions" | "openai-responses" | "anthropic-messages" => Ok(()),
        other => Err(format!(
            "unknown --api `{other}` (expected openai-completions, openai-responses, or anthropic-messages)"
        )),
    }
}

impl CliArgs {
    pub fn parse_from<I: IntoIterator<Item = String>>(iter: I) -> Result<CliParseOutcome, String> {
        let mut args = Self::default();
        let mut system_explicit = false;
        let mut it = iter.into_iter().peekable();
        if it.peek().is_some_and(|f| f == "--init-sandbox") {
            it.next();
            let root = next_flag_value(&mut it, "--init-sandbox")?;
            if root.trim().is_empty() || it.next().is_some() {
                return Err("--init-sandbox requires exactly one new directory".into());
            }
            return Ok(CliParseOutcome::InitSandbox(root));
        }
        if it.peek().is_some_and(|f| f == "--mcp-repin") {
            it.next();
            let server = next_flag_value(&mut it, "--mcp-repin")?;
            let trimmed = server.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') || it.next().is_some() {
                return Err("--mcp-repin requires exactly one non-empty server name".into());
            }
            return Ok(CliParseOutcome::McpRepin {
                server: trimmed.to_string(),
            });
        }
        if it.peek().is_some_and(|f| f == "sandbox") {
            return crate::sandbox_command::parse_grouped_subcommand(it.collect()).map(|action| {
                match action {
                    crate::sandbox_command::GroupedSandboxAction::Help(text) => {
                        CliParseOutcome::Help(text)
                    }
                    crate::sandbox_command::GroupedSandboxAction::Init(root) => {
                        CliParseOutcome::InitSandbox(root)
                    }
                    crate::sandbox_command::GroupedSandboxAction::EnableLoopback(workspace) => {
                        CliParseOutcome::EnableSandboxLoopback { workspace }
                    }
                    crate::sandbox_command::GroupedSandboxAction::CleanupAcls(workspace) => {
                        CliParseOutcome::CleanupSandboxAcls { workspace }
                    }
                    crate::sandbox_command::GroupedSandboxAction::Command(cmd) => {
                        CliParseOutcome::SandboxCommand(cmd)
                    }
                }
            });
        }
        if it.peek().is_some_and(|f| f == "--sandbox-enable-loopback") {
            let workspace = crate::sandbox_command::parse_enable_loopback_workspace(it.collect())?;
            return Ok(CliParseOutcome::EnableSandboxLoopback { workspace });
        }
        if it.peek().is_some_and(|f| f == "--sandbox-cleanup") {
            let workspace = crate::sandbox_command::parse_optional_workspace_flag(
                it.collect(),
                "--sandbox-cleanup",
            )?;
            return Ok(CliParseOutcome::CleanupSandboxAcls { workspace });
        }
        if it.peek().is_some_and(|f| f == "--internal-proxy-bridge") {
            let (unix_socket, program, args) =
                crate::sandbox_command::parse_internal_proxy_bridge_parts(
                    it.map(std::ffi::OsString::from),
                )?;
            return Ok(CliParseOutcome::InternalProxyBridge {
                unix_socket,
                program,
                args,
            });
        }
        if it
            .peek()
            .is_some_and(|f| crate::sandbox_command::is_subcommand(f))
        {
            return crate::sandbox_command::parse(it.collect())
                .map(CliParseOutcome::SandboxCommand);
        }
        let mut workspace_explicit = false;
        let mut sandbox_mode_explicit = false;
        let mut requested_access = None;
        let mut sandbox_allow_network_explicit = false;
        let mut sandbox_limits_explicit = false;
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(CliParseOutcome::Help(cli_help_text())),
                "-V" | "--version" => {
                    return Ok(CliParseOutcome::Version(format!(
                        "elfin {}",
                        env!("CARGO_PKG_VERSION")
                    )));
                }
                "--tui" => args.mode = UiMode::Tui,
                "--cli" | "--plain" => args.mode = UiMode::Cli,
                "--json" => {
                    args.json_output = true;
                    args.mode = UiMode::Headless;
                }
                "--no-color" => args.color = false,
                "--no-thinking" => args.show_thinking = false,
                "--no-metrics" => args.show_metrics = false,
                "--settings" => {
                    args.settings_path = Some(next_non_empty_flag(&mut it, "--settings")?)
                }
                "--provider" => {
                    let raw = next_flag_value(&mut it, "--provider")?;
                    args.provider = ProviderPreset::parse(&raw)?;
                    args.provider_explicit = true;
                    if !args.model_explicit {
                        args.model = args.provider.default_model().to_string();
                    }
                }
                "--api" => {
                    let raw = next_flag_value(&mut it, "--api")?;
                    validate_api_name(&raw)?;
                    args.api = Some(raw);
                }
                "--base-url" => args.base_url = Some(next_flag_value(&mut it, "--base-url")?),
                "--api-key" => {
                    args.api_key = Some(next_non_empty_flag(&mut it, "--api-key")?);
                    args.api_key_env = None;
                    args.api_key_explicit = true;
                }
                "--api-key-env" => {
                    args.api_key_env = Some(next_non_empty_flag(&mut it, "--api-key-env")?);
                    args.api_key = None;
                    args.api_key_explicit = false;
                }
                "--ca-cert" => args.ca_cert_path = Some(next_non_empty_flag(&mut it, "--ca-cert")?),
                "--model" => {
                    args.model = next_non_empty_flag(&mut it, "--model")?;
                    args.model_explicit = true;
                }
                "--reasoning" | "--reasoning-effort" => {
                    let raw = next_non_empty_flag(&mut it, &arg)?;
                    args.reasoning = elfin_ir::ReasoningSetting::parse_cli(&raw)?;
                    args.reasoning_explicit = true;
                }
                "--system" => {
                    args.system_prompt = next_flag_value(&mut it, "--system")?;
                    args.system_explicit = true;
                    system_explicit = true;
                }
                "--workspace" => {
                    workspace_explicit = true;
                    args.workspace = Some(next_flag_value(&mut it, "--workspace")?);
                }
                "--sandbox" => {
                    let root = next_flag_value(&mut it, "--sandbox")?;
                    if root.trim().is_empty() || args.sandbox_root.is_some() {
                        return Err("--sandbox requires one directory".into());
                    }
                    args.sandbox_root = Some(root);
                }
                "--sandbox-mode" | "--no-sandbox" => {
                    let raw = if arg == "--no-sandbox" {
                        "off".into()
                    } else {
                        next_flag_value(&mut it, "--sandbox-mode")?
                    };
                    let mode = match elfin_ir::SandboxModeKind::parse_cli(&raw) {
                        Some(elfin_ir::SandboxModeKind::OfflineSnapshot) => {
                            return Err("use `--sandbox <dir>` for offline snapshot mode (`--sandbox-mode` accepts `workspace` or `off`)".into());
                        }
                        Some(mode) => mode,
                        None => {
                            return Err(format!(
                                "invalid --sandbox-mode `{raw}` (expected: workspace, off)"
                            ))
                        }
                    };
                    if sandbox_mode_explicit && args.sandbox_mode != mode {
                        return Err("conflicting --sandbox-mode / --no-sandbox selections".into());
                    }
                    args.sandbox_mode = mode;
                    sandbox_mode_explicit = true;
                }
                "--sandbox-allow-network" => {
                    args.sandbox_network = elfin_ir::SandboxNetworkMode::HostUnrestricted;
                    sandbox_allow_network_explicit = true;
                }
                "--sandbox-allow-domain" => {
                    let raw = next_flag_value(&mut it, "--sandbox-allow-domain")?;
                    args.sandbox_allow_domains
                        .push(crate::sandbox_command::normalize_allow_domain(&raw)?);
                }
                "--sandbox-allow-preset" => {
                    let raw = next_flag_value(&mut it, "--sandbox-allow-preset")?;
                    args.sandbox_allow_presets
                        .push(crate::sandbox_command::parse_allow_preset(&raw)?);
                }
                "--sandbox-credential" => {
                    let raw = next_flag_value(&mut it, "--sandbox-credential")?;
                    crate::sandbox_command::validate_credential_spec(&raw)?;
                    args.sandbox_credentials.push(raw);
                }
                "--sandbox-allow-advisory-proxy" => args.sandbox_allow_advisory_proxy = true,
                "--sandbox-enable-loopback" | "--sandbox-cleanup" | "--internal-proxy-bridge" => {
                    return Err(format!(
                        "{arg} is a standalone command and cannot be combined with other flags"
                    ));
                }
                "--sandbox-memory-mb" => {
                    let raw = next_flag_value(&mut it, "--sandbox-memory-mb")?;
                    let mb = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid `--sandbox-memory-mb` `{raw}`"))?;
                    let bytes =
                        mb.checked_mul(1024 * 1024)
                            .filter(|&b| b > 0)
                            .ok_or_else(|| {
                                "--sandbox-memory-mb must be >= 1 and within addressable memory"
                                    .to_string()
                            })?;
                    args.sandbox_memory_bytes = bytes;
                    sandbox_limits_explicit = true;
                }
                "--sandbox-max-procs" => {
                    args.sandbox_max_procs = next_positive_u32(&mut it, "--sandbox-max-procs")?;
                    sandbox_limits_explicit = true;
                }
                "--mcp-repin" | "--init-sandbox" => {
                    return Err(format!(
                        "{arg} is a standalone command and cannot be combined with other flags"
                    ));
                }
                "--add-read-dir" => args
                    .extra_read_dirs
                    .push(next_flag_value(&mut it, "--add-read-dir")?),
                "--add-write-dir" | "--sandbox-write-dir" => {
                    args.extra_write_dirs.push(next_flag_value(&mut it, &arg)?)
                }
                "--access" | "--full-access" => {
                    let profile = if arg == "--full-access" {
                        elfin_ir::AccessProfile::FullAccess
                    } else {
                        let raw = next_flag_value(&mut it, "--access")?;
                        elfin_ir::AccessProfile::parse_cli(&raw).ok_or_else(|| {
                            format!("invalid --access `{raw}` (expected: read-only, standard, full, full-bypass)")
                        })?
                    };
                    if requested_access
                        .replace(profile)
                        .is_some_and(|prev| prev != profile)
                    {
                        return Err("conflicting --access / --full-access selections".into());
                    }
                }
                "--no-tools" | "--chat-only" => args.workspace = None,
                "--no-web" => args.no_web = true,
                "--isolate-tools" => args.isolate_tools = true,
                "--enable-shell" | "--no-shell" => {
                    args.no_shell_explicit = arg == "--no-shell";
                    args.enable_shell = !args.no_shell_explicit;
                }
                "--commit-base" => {
                    args.commit_base = Some(next_flag_value(&mut it, "--commit-base")?)
                }
                "--read-only" => {
                    args.read_only = true;
                    args.read_only_explicit = true;
                }
                "--permission-mode" => {
                    let raw = next_flag_value(&mut it, "--permission-mode")?;
                    let mode = elfin_ir::PermissionMode::parse_cli(&raw).ok_or_else(|| {
                        format!(
                            "invalid --permission-mode `{raw}` (expected: auto, accept-edits, bypass)"
                        )
                    })?;
                    args.permission_mode = mode;
                    args.permission_mode_explicit = true;
                }
                "--approve-writes" => {
                    args.permission_mode = elfin_ir::PermissionMode::AcceptEdits;
                    args.permission_mode_explicit = true;
                }
                "--audit-log" => {
                    args.audit_log_path = Some(next_non_empty_flag(&mut it, "--audit-log")?);
                    args.no_audit_log = false;
                }
                "--no-audit-log" => {
                    args.no_audit_log = true;
                    args.audit_log_path = None;
                }
                "--dangerously-skip-permissions" | "--dangerously-allow-all" => {
                    args.permission_mode = elfin_ir::PermissionMode::BypassPermissions;
                    args.permission_mode_explicit = true;
                }
                "--session-dir" => {
                    args.session_dir = Some(next_flag_value(&mut it, "--session-dir")?)
                }
                "--ephemeral" | "--no-session" => args.ephemeral_session = true,
                "--spill-dir" => {
                    args.spill_dir = Some(next_non_empty_flag(&mut it, "--spill-dir")?)
                }
                "--session-id" => {
                    args.session_id = next_non_empty_flag(&mut it, "--session-id")?;
                    args.session_id_explicit = true;
                }
                "--import-legacy-session" => {
                    args.import_legacy_session =
                        Some(next_flag_value(&mut it, "--import-legacy-session")?)
                }
                "--repair-session" => args.repair_session = true,
                "--resume" | "-r" => args.resume = true,
                s if s.starts_with("--resume=") || s.starts_with("-r=") => {
                    let raw = s.split_once('=').map(|(_, v)| v.trim()).unwrap_or("");
                    if raw.is_empty() {
                        return Err("option `--resume=<id>` requires a non-empty value".to_string());
                    }
                    args.session_id = raw.to_string();
                    args.session_id_explicit = true;
                    args.resume = true;
                }
                "--continue" | "-c" => args.continue_latest = true,
                "--max-turns" => args.max_turns = Some(next_positive_u32(&mut it, "--max-turns")?),
                "--max-tool-calls" => {
                    args.max_tool_calls = Some(next_positive_u32(&mut it, "--max-tool-calls")?);
                }
                "--max-wall-time-ms" => {
                    let raw = next_flag_value(&mut it, "--max-wall-time-ms")?;
                    let n = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid `--max-wall-time-ms` `{raw}`"))?;
                    if n == 0 {
                        return Err("--max-wall-time-ms must be >= 1".to_string());
                    }
                    args.max_wall_time_ms = Some(n);
                }
                "--max-cost-usd" => {
                    let raw = next_flag_value(&mut it, "--max-cost-usd")?;
                    let v = raw
                        .parse::<f64>()
                        .map_err(|_| format!("invalid `--max-cost-usd` `{raw}`"))?;
                    if !v.is_finite() || v <= 0.0 {
                        return Err("--max-cost-usd must be finite and > 0".to_string());
                    }
                    args.max_cost_usd = Some(v);
                }
                "--trace-jsonl" => {
                    let path = next_flag_value(&mut it, "--trace-jsonl")?;
                    if path.trim().is_empty() {
                        return Err("--trace-jsonl path must not be empty".to_string());
                    }
                    args.trace_jsonl = Some(path);
                }
                "-p" | "--prompt" => args.prompts.push(next_flag_value(&mut it, &arg)?),
                other => {
                    if other.starts_with('-') {
                        return Err(format!("unknown option `{other}`"));
                    }
                    if args.prompts.is_empty()
                        && other == "sandbox"
                        && it
                            .peek()
                            .is_some_and(|n| crate::sandbox_command::is_grouped_subcommand_name(n))
                    {
                        return Err("`sandbox <subcommand>` is a standalone command and cannot be combined with other flags (run `elfin sandbox <subcommand>` directly)".into());
                    }
                    args.prompts.push(other.to_string());
                }
            }
        }

        if args.read_only_explicit
            && sandbox_mode_explicit
            && args.sandbox_mode == elfin_ir::SandboxModeKind::Off
        {
            return Err("--read-only conflicts with disabling the workspace sandbox".into());
        }
        // Resolve a preset once, after reading all independent restrictions, in either order.
        if let Some(profile) = requested_access {
            let sandbox_on = args.sandbox_mode == elfin_ir::SandboxModeKind::InPlaceWorkspace;
            if (sandbox_mode_explicit && profile.uses_os_sandbox() != sandbox_on)
                || (args.read_only_explicit && !profile.is_read_only())
                || (args.permission_mode_explicit
                    && args.permission_mode != profile.permission_mode())
                || args.workspace.is_none()
            {
                return Err(
                    "conflicting --access and sandbox, read-only, permission or tool flags".into(),
                );
            }
            args.apply_access_profile(profile, true);
            sandbox_mode_explicit = true;
        }
        args.sandbox_mode_explicit = sandbox_mode_explicit;
        let has_any_proxy_flags = !args.sandbox_allow_domains.is_empty()
            || !args.sandbox_allow_presets.is_empty()
            || !args.sandbox_credentials.is_empty()
            || args.sandbox_allow_advisory_proxy;

        if let Some(root) = args.sandbox_root.as_ref() {
            if workspace_explicit
                || args.workspace.is_none()
                || !args.extra_read_dirs.is_empty()
                || !args.extra_write_dirs.is_empty()
            {
                return Err("--sandbox owns its workspace and cannot be combined with --workspace, extra read/write directories or --no-tools".into());
            }
            if sandbox_mode_explicit
                || sandbox_allow_network_explicit
                || sandbox_limits_explicit
                || has_any_proxy_flags
            {
                return Err("--sandbox <dir> (offline snapshot) is immutable and cannot be combined with --no-sandbox, --sandbox-mode, --sandbox-allow-network, --sandbox-allow-domain, --sandbox-allow-preset, --sandbox-credential, --sandbox-allow-advisory-proxy, --sandbox-memory-mb, or --sandbox-max-procs".into());
            }
            args.workspace = Some(
                std::path::Path::new(root)
                    .join("work")
                    .to_string_lossy()
                    .into_owned(),
            );
            args.isolate_tools = true;
            args.sandbox_mode = elfin_ir::SandboxModeKind::OfflineSnapshot;
        } else if args.workspace.is_none() {
            if sandbox_mode_explicit
                && args.sandbox_mode == elfin_ir::SandboxModeKind::InPlaceWorkspace
            {
                return Err("--sandbox-mode workspace cannot be combined with --no-tools".into());
            }
            args.sandbox_mode = elfin_ir::SandboxModeKind::Off;
        }
        crate::sandbox_command::validate_proxy_flag_combination(
            has_any_proxy_flags,
            sandbox_allow_network_explicit,
            &args.sandbox_network,
            args.sandbox_mode,
        )?;
        if args.commit_base.is_some()
            && (args.workspace.is_none() || !args.enable_shell || args.read_only)
        {
            return Err("--commit-base requires a writable workspace with shell enabled".into());
        }
        if args.workspace.is_none() && !system_explicit {
            args.system_prompt = "You are elfin, a concise, helpful AI assistant.".to_string();
        }
        if args.isolate_tools && args.workspace.is_none() {
            return Err("--isolate-tools cannot be combined with --no-tools".to_string());
        }
        if args.import_legacy_session.is_some()
            && (args.session_dir.is_none() || args.continue_latest || args.repair_session)
        {
            return Err("--import-legacy-session requires --session-dir without --continue or --repair-session".into());
        }
        if args.repair_session && args.session_dir.is_none() {
            return Err("--repair-session requires --session-dir <dir>".to_string());
        }

        Ok(CliParseOutcome::Run(Box::new(args)))
    }

    pub fn apply_access_profile(&mut self, profile: elfin_ir::AccessProfile, set_permission: bool) {
        self.access_profile = Some(profile);
        self.read_only = profile.is_read_only();
        self.read_only_explicit = true;
        self.enable_shell &= !profile.is_read_only();
        self.sandbox_mode = if profile.uses_os_sandbox() {
            elfin_ir::SandboxModeKind::InPlaceWorkspace
        } else {
            elfin_ir::SandboxModeKind::Off
        };
        self.sandbox_mode_explicit = true;
        if set_permission {
            self.permission_mode = profile.permission_mode();
            self.permission_mode_explicit = true;
        }
    }

    pub fn to_plugin_config(&self) -> CliPluginConfig {
        let workspace_label = match self.workspace.as_deref() {
            Some(".") => std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
                .or_else(|| Some(".".to_string())),
            Some(other) => Some(other.to_string()),
            None => None,
        };
        CliPluginConfig {
            mode: self.mode,
            model: Some(self.model.clone()),
            reasoning: self.reasoning,
            session_id: self.session_id.clone(),
            show_thinking: self.show_thinking,
            show_metrics: self.show_metrics,
            color: self.color,
            json_output: self.json_output,
            workspace_label,
            isolated_tools: self.isolate_tools,
            sandboxed: self.sandbox_root.is_some(),
            sandbox_status: elfin_ir::SandboxStatusReport::unconfined(),
            sandbox_proxy_summary: None,
            commit_expected: self.commit_base.is_some(),
            read_only: self.read_only,
            access_profile: self.access_profile.unwrap_or_else(|| {
                elfin_ir::AccessProfile::from_posture(
                    self.read_only,
                    self.sandbox_mode,
                    self.permission_mode,
                )
            }),
            settings_path: self.settings_path.clone(),
            provider: Some(self.provider.name().to_string()),
            api: self.api.clone(),
            base_url: self.base_url.clone(),
            api_key_env: self.api_key_env.clone(),
            ca_cert_path: self.ca_cert_path.clone(),
            continue_latest: self.continue_latest,
            resume_picker: self.resume_picker,
        }
    }
}

pub fn required_api_key_env(args: &CliArgs) -> Option<String> {
    if args
        .api_key
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty())
    {
        return None;
    }
    if let Some(var) = &args.api_key_env {
        return Some(var.clone());
    }
    if args.base_url.is_none() {
        return Some(args.provider.default_api_key_env().to_string());
    }
    None
}

pub fn has_configured_api_key(args: &CliArgs) -> bool {
    if let Some(raw) = args
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(var) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
            return std::env::var(var)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
        }
        return true;
    }
    match required_api_key_env(args) {
        Some(env_var) => std::env::var(&env_var)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false),
        None => true,
    }
}

pub use elfin_provider::transport::tls::{
    resolve_ca_cert_path, resolve_ca_cert_path_with, resolve_ca_cert_with_source,
    resolve_ca_cert_with_source_from, CaCertSource,
};

pub fn build_provider_config(args: &CliArgs) -> Value {
    let api = args
        .api
        .as_deref()
        .unwrap_or_else(|| args.provider.default_api());
    let base_url = args
        .base_url
        .as_deref()
        .unwrap_or_else(|| args.provider.default_base_url());
    let api_key = args
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| args.api_key_env.as_deref().map(|v| format!("${{{v}}}")));
    let mut cfg = build_provider_config_value(
        args.provider,
        api,
        base_url,
        api_key.as_deref(),
        &args.model,
        &[],
    );
    if let Some(ca_cert) = resolve_ca_cert_path(args.ca_cert_path.as_deref()) {
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("ca_cert_path".to_string(), json!(ca_cert));
        }
    }
    cfg
}

pub fn build_provider_config_value(
    preset: ProviderPreset,
    api: &str,
    base_url: &str,
    api_key: Option<&str>,
    model: &str,
    extra_aliases: &[String],
) -> Value {
    let provider_name = preset.name();
    let preset_spec = crate::catalog::lookup_provider_preset(provider_name);

    let mut provider_entry = Map::new();
    provider_entry.insert("api".to_string(), json!(api));
    provider_entry.insert("base_url".to_string(), json!(base_url));
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        provider_entry.insert("api_key".to_string(), json!(key));
    } else if let Some(spec) = preset_spec {
        if crate::catalog::matches_official_host(spec, base_url)
            && !spec.default_api_key_env.trim().is_empty()
        {
            provider_entry.insert("api_key_env".to_string(), json!(spec.default_api_key_env));
        }
    }
    if let Some(compat) = preset_spec.and_then(|p| p.compat_by_api.get(api)) {
        provider_entry.insert("compat".to_string(), compat.clone());
    }

    let emit_per_model_image_compat =
        preset_spec.is_some_and(|p| p.per_model_image_input_compat_apis.iter().any(|a| a == api));
    let unknown_image_input = preset_spec.is_none_or(|p| p.unknown_model_image_input);

    let build_model_entry = |id: &str| -> Value {
        let mut m = Map::new();
        m.insert("id".to_string(), json!(id));
        m.insert("provider".to_string(), json!(provider_name));
        if let Some(spec) = crate::catalog::lookup_known_model(id) {
            if spec.reasoning {
                m.insert("reasoning".to_string(), json!(true));
            }
            m.insert("context_window".to_string(), json!(spec.context_window));
            m.insert("max_tokens".to_string(), json!(spec.max_tokens));
            m.insert(
                "cost".to_string(),
                json!({
                    "input": spec.cost.input,
                    "output": spec.cost.output,
                    "cache_read": spec.cost.cache_read,
                    "cache_write": spec.cost.cache_write,
                }),
            );
            let mut model_compat = Map::new();
            if emit_per_model_image_compat {
                model_compat.insert(
                    "supports_image_input".to_string(),
                    json!(spec.supports_image_input),
                );
            }
            if !spec.supports_temperature {
                model_compat.insert("supports_temperature".to_string(), json!(false));
            }
            if !model_compat.is_empty() {
                m.insert("compat".to_string(), Value::Object(model_compat));
            }
        } else {
            let max_tokens = crate::catalog::default_max_tokens_for_model(id, false);
            m.insert("max_tokens".to_string(), json!(max_tokens));
            if emit_per_model_image_compat {
                m.insert(
                    "compat".to_string(),
                    json!({ "supports_image_input": unknown_image_input }),
                );
            }
        }
        Value::Object(m)
    };

    let mut models = Map::new();
    for id in preset_spec
        .into_iter()
        .flat_map(|s| s.preload_models.iter())
    {
        models.insert(id.clone(), build_model_entry(id));
    }
    models
        .entry(model.to_string())
        .or_insert_with(|| build_model_entry(model));
    for alias in extra_aliases.iter().filter(|a| !a.trim().is_empty()) {
        models
            .entry(alias.clone())
            .or_insert_with(|| build_model_entry(alias));
    }
    let providers = Map::from_iter([(provider_name.to_string(), Value::Object(provider_entry))]);
    json!({
        "providers": providers,
        "models": models,
        "default_model": model,
        "default_timeouts": {
            "first_chunk": { "secs": 60, "nanos": 0 },
            "idle": { "secs": 60, "nanos": 0 },
            "total": { "secs": 1800, "nanos": 0 }
        }
    })
}
