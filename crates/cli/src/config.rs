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
    pub settings_path: Option<String>,
    pub provider: Option<String>,
    pub api: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub ca_cert_path: Option<String>,
    pub continue_latest: bool,
}

impl Default for CliPluginConfig {
    fn default() -> Self {
        Self {
            mode: UiMode::Auto,
            model: None,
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
            settings_path: None,
            provider: None,
            api: None,
            base_url: None,
            api_key_env: None,
            ca_cert_path: None,
            continue_latest: false,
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

pub fn cli_config_schema() -> String {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "CliPluginConfig",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["auto", "tui", "cli", "headless"]
            },
            "model": { "type": ["string", "null"] },
            "session_id": { "type": "string" },
            "show_thinking": { "type": "boolean" },
            "show_metrics": { "type": "boolean" },
            "color": { "type": "boolean" },
            "json_output": { "type": "boolean" },
            "workspace_label": { "type": ["string", "null"] },
            "isolated_tools": { "type": "boolean" },
            "sandboxed":{"type":"boolean"},
            "sandbox_status": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": { "type": "string", "enum": ["in_place_workspace", "offline_snapshot", "off"] },
                    "backend": { "type": "string" },
                    "enforcement": { "type": "string", "enum": ["full", "partial", "unconfined"] },
                    "network_isolated": { "type": "boolean" },
                    "sensitive_paths_masked": { "type": "boolean" },
                    "memory_limit_bytes": { "type": ["integer", "null"] },
                    "max_processes": { "type": ["integer", "null"] },
                    "gaps": { "type": "array", "items": { "type": "string" } }
                }
            },
            "sandbox_proxy_summary": { "type": ["string", "null"] },
            "commit_expected": { "type": "boolean" },
            "read_only": { "type": "boolean" },
            "settings_path": { "type": ["string", "null"] },
            "provider": { "type": ["string", "null"] },
            "api": { "type": ["string", "null"] },
            "base_url": { "type": ["string", "null"] },
            "api_key_env": { "type": ["string", "null"] },
            "ca_cert_path": { "type": ["string", "null"] },
            "continue_latest": { "type": "boolean" }
        }
    })
    .to_string()
}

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
    pub provider_explicit: bool,
    pub model_explicit: bool,
    pub system_prompt: String,
    pub system_explicit: bool,
    pub workspace: Option<String>,
    pub extra_read_dirs: Vec<String>,
    pub isolate_tools: bool,
    pub sandbox_root: Option<String>,
    pub sandbox_mode: elfin_ir::SandboxModeKind,
    pub sandbox_network: elfin_ir::SandboxNetworkMode,
    pub sandbox_memory_bytes: usize,
    pub sandbox_max_procs: u32,
    pub sandbox_allow_domains: Vec<String>,
    pub sandbox_allow_presets: Vec<String>,
    pub sandbox_credentials: Vec<String>,
    pub sandbox_allow_advisory_proxy: bool,
    pub enable_shell: bool,
    pub commit_base: Option<String>,
    pub read_only: bool,
    pub permission_mode: elfin_ir::PermissionMode,
    pub audit_log_path: Option<String>,
    pub no_audit_log: bool,
    pub session_dir: Option<String>,
    pub ephemeral_session: bool,
    pub session_id: String,
    pub repair_session: bool,
    pub import_legacy_session: Option<String>,
    pub resume: bool,
    pub continue_latest: bool,
    pub max_turns: Option<u32>,
    pub max_tool_calls: Option<u32>,
    pub max_wall_time_ms: Option<u64>,
    pub max_cost_usd: Option<f64>,
    pub spill_dir: Option<String>,
    pub trace_jsonl: Option<String>,
    pub mcp_servers: Vec<elfin_tools::McpServerConfig>,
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
            provider_explicit: false,
            model_explicit: false,
            system_prompt: "You are elfin, a concise AI coding agent. Use the mounted workspace tools to inspect files before answering questions about the repository.".to_string(),
            system_explicit: false,
            workspace: Some(".".to_string()),
            extra_read_dirs: Vec::new(),
            isolate_tools: false,
            sandbox_root: None,
            sandbox_mode: elfin_ir::SandboxModeKind::InPlaceWorkspace,
            sandbox_network: elfin_ir::SandboxNetworkMode::Disabled,
            sandbox_memory_bytes: elfin_sandbox::DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
            sandbox_max_procs: elfin_sandbox::DEFAULT_INPLACE_MAX_PROCESSES,
            sandbox_allow_domains: Vec::new(),
            sandbox_allow_presets: Vec::new(),
            sandbox_credentials: Vec::new(),
            sandbox_allow_advisory_proxy: false,
            enable_shell: true,
            commit_base: None,
            read_only: false,
            permission_mode: elfin_ir::PermissionMode::Auto,
            audit_log_path: None,
            no_audit_log: false,
            session_dir: None,
            ephemeral_session: false,
            session_id: DEFAULT_SESSION_ID.to_string(),
            repair_session: false,
            import_legacy_session: None,
            resume: false,
            continue_latest: false,
            max_turns: None,
            max_tool_calls: None,
            max_wall_time_ms: None,
            max_cost_usd: None,
            spill_dir: None,
            trace_jsonl: None,
            mcp_servers: Vec::new(),
            prompts: Vec::new(),
        }
    }
}

pub fn cli_help_text() -> String {
    concat!(
        "elfin — modular AI agent CLI/TUI powered by corin\n\n",
        "USAGE:\n",
        "  elfin [OPTIONS] [PROMPT...]\n",
        "  elfin sandbox <SUBCOMMAND> [ARGS...]   (run `elfin sandbox --help` for cleanup / loopback / offline commands)\n\n",
        "UI OPTIONS:\n",
        "  --tui                      Force ANSI TUI mode\n",
        "  --cli, --plain             Force plain line-oriented CLI mode\n",
        "  --json                     Emit NDJSON AgentEventEnvelope stream (headless)\n",
        "  --no-color                 Disable ANSI colors (also honors NO_COLOR)\n",
        "  --no-thinking              Hide model thinking deltas\n",
        "  --no-metrics               Hide per-turn latency/token summary\n",
        "  --trace-jsonl <path>       Append Corin TraceRecord JSONL for every governed RPC\n\n",
        "PROVIDER & MODEL OPTIONS:\n",
        "  --settings <path>          Settings JSON path (default: ~/.elfin/settings.json)\n",
        "  --provider <name>          deepseek (default) | openai | anthropic | openrouter | moonshot\n",
        "  --api <wire>               openai-completions | openai-responses | anthropic-messages\n",
        "  --base-url <url>           Override provider API base URL\n",
        "  --api-key <key>            API key string or ${ENV_VAR}\n",
        "  --api-key-env <VAR>        Environment variable name holding the API key\n",
        "  --ca-cert <path>           Custom PEM CA bundle (also honors ELFIN_CA_CERT / SSL_CERT_FILE)\n",
        "  --model <id>               Model alias / ID\n",
        "  --system <prompt>          System prompt\n\n",
        "WORKSPACE & PROCESS ISOLATION OPTIONS:\n",
        "  --workspace <dir>          Mount tools@1 confined to <dir> (default: current directory '.')\n",
        "  --add-read-dir <dir>       Add an extra read-only directory for read_file/list_dir/search_files (repeatable)\n",
        "  --no-tools, --chat-only    Disable workspace tools (pure chat mode)\n",
        "  --sandbox-mode <mode>      OS sandbox mode: workspace (default) | off\n",
        "  --no-sandbox               Disable OS sandbox (alias for --sandbox-mode off)\n",
        "  --sandbox-allow-network    Allow host network inside workspace sandbox (reported as partial)\n",
        "  --sandbox-allow-domain <D> Allow HTTPS egress domain/wildcard via host loopback proxy (repeatable)\n",
        "  --sandbox-allow-preset <P> Allow ecosystem domains via host proxy: rust | node | python | github (repeatable)\n",
        "  --sandbox-credential <S>   Zero-trust credential broker route: <preset>@<ENV> or <id>=<https://origin>@<ENV>[:<hdr>[:<scheme>]]\n",
        "  --sandbox-allow-advisory-proxy  Allow advisory proxy mode on unelevated Windows without LoopbackExempt (reported as partial)\n",
        "  --sandbox-enable-loopback [dir] Register Windows AppContainer loopback exemption for [dir] (default: '.')\n",
        "  --sandbox-cleanup [dir]    Remove leftover Windows AppContainer ACLs for [dir] (alias: `elfin sandbox cleanup`)\n",
        "  --sandbox-memory-mb <MB>   Override workspace sandbox memory limit in MiB (default: 6144)\n",
        "  --sandbox-max-procs <N>    Override workspace sandbox max processes (default: 128)\n",
        "  --mcp-repin <server>       Clear persisted MCP schema pins for <server> so next connect re-pins\n",
        "  --init-sandbox <new-dir>   Create a dedicated offline workspace and install the tools worker\n",
        "  --sandbox <dir>            Run offline tools (Windows AppContainer or Linux Bubblewrap)\n",
        "  --sandbox-create DIR PROJECT FILE...     Provision a new workspace and import selected files\n",
        "  --sandbox-status DIR                     Inspect worker, pending changes, conflicts and recovery token\n",
        "  --sandbox-plan DIR [FILE...]             Review selected changes (default all changed tracked files)\n",
        "  --sandbox-apply DIR [FILE] TOKEN         Apply a reviewed batch (or single FILE) after rechecking\n",
        "  --sandbox-rollback DIR [FILE] TOKEN      Undo a batch / recover publication (or restore single FILE baseline)\n",
        "  --sandbox-accept DIR TOKEN               Keep an applied batch as the new baseline, ending rollback\n",
        "  --sandbox-import DIR PROJECT FILE...     Snapshot explicit relative paths, using / separators\n",
        "  --sandbox-diff DIR [FILE]                List tracked changes or show the replacement hunk and token\n",
        "  --sandbox-fetch DIR HTTPS_URL SHA256 FILE  Import one pinned artifact, never overwrite\n",
        "  --isolate-tools            Run tools@1 in an isolated worker subprocess (fault-domain isolation)\n",
        "  --enable-shell             Allow shell tool execution when --workspace is set (default)\n",
        "  --commit-base <hash>       Observe Git status for a requested commit (full starting hash)\n",
        "  --no-shell                 Disable shell tool\n",
        "  --read-only                Read-only inspection mode (hide write/shell tools)\n",
        "  --permission-mode <mode>   Permission mode: auto (default) | accept-edits | bypass\n",
        "  --audit-log <path>         Append permission audit JSONL to <path> (default: ~/.elfin/audit/permission.jsonl)\n",
        "  --no-audit-log             Disable default permission audit JSONL logging\n",
        "  --dangerously-skip-permissions\n",
        "                             Skip approval prompts (alias for --permission-mode bypass)\n",
        "  --approve-writes           Alias for --permission-mode accept-edits\n",
        "  --dangerously-allow-all    Legacy alias for --permission-mode bypass\n\n",
        "SESSION & EXECUTION OPTIONS:\n",
        "  --import-legacy-session <id> Import text from a flat --session-dir into a new scoped session\n",
        "  --session-dir <dir>        Mount persistent JSONL session@1 under <dir>\n",
        "  --ephemeral, --no-session  Disable default interactive session persistence\n",
        "  --session-id <id>          Session ID (default: default)\n",
        "  --repair-session           Repair torn trailing JSONL line before running\n",
        "  --resume                   Resume persisted session before prompting\n",
        "  -c, --continue             Automatically continue the most recent saved session\n",
        "  --spill-dir <dir>          Spill oversized tool outputs to <dir>\n",
        "  --max-turns <N>            Optional hard limit on LLM turns per run (default: unlimited)\n",
        "  --max-tool-calls <N>       Optional hard limit on tool calls per run (default: unlimited)\n",
        "  --max-wall-time-ms <MS>    Optional hard wall-clock limit in milliseconds\n",
        "  --max-cost-usd <USD>       Estimated per-run admission budget (requires pricing and usage, last call may exceed it)\n",
        "  -p, --prompt <text>        Run a scripted prompt and exit (repeatable)\n",
        "  -h, --help                 Print help\n",
        "  -V, --version              Print version\n",
    )
    .to_string()
}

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
                "--sandbox-mode" => {
                    let raw = next_flag_value(&mut it, "--sandbox-mode")?;
                    match elfin_ir::SandboxModeKind::parse_cli(&raw) {
                        Some(elfin_ir::SandboxModeKind::InPlaceWorkspace) => {
                            args.sandbox_mode = elfin_ir::SandboxModeKind::InPlaceWorkspace;
                            sandbox_mode_explicit = true;
                        }
                        Some(elfin_ir::SandboxModeKind::Off) => {
                            args.sandbox_mode = elfin_ir::SandboxModeKind::Off;
                            sandbox_mode_explicit = true;
                        }
                        Some(elfin_ir::SandboxModeKind::OfflineSnapshot) => {
                            return Err("use `--sandbox <dir>` for offline snapshot mode (`--sandbox-mode` accepts `workspace` or `off`)".into());
                        }
                        None => {
                            return Err(format!(
                                "invalid --sandbox-mode `{raw}` (expected: workspace, off)"
                            ));
                        }
                    }
                }
                "--no-sandbox" => {
                    args.sandbox_mode = elfin_ir::SandboxModeKind::Off;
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
                "--no-tools" | "--chat-only" => args.workspace = None,
                "--isolate-tools" => args.isolate_tools = true,
                "--enable-shell" => args.enable_shell = true,
                "--commit-base" => {
                    args.commit_base = Some(next_flag_value(&mut it, "--commit-base")?)
                }
                "--no-shell" => args.enable_shell = false,
                "--read-only" => args.read_only = true,
                "--permission-mode" => {
                    let raw = next_flag_value(&mut it, "--permission-mode")?;
                    let mode = elfin_ir::PermissionMode::parse_cli(&raw).ok_or_else(|| {
                        format!(
                            "invalid --permission-mode `{raw}` (expected: auto, accept-edits, bypass)"
                        )
                    })?;
                    args.permission_mode = mode;
                }
                "--approve-writes" => {
                    args.permission_mode = elfin_ir::PermissionMode::AcceptEdits;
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
                }
                "--session-dir" => {
                    args.session_dir = Some(next_flag_value(&mut it, "--session-dir")?)
                }
                "--ephemeral" | "--no-session" => args.ephemeral_session = true,
                "--spill-dir" => {
                    args.spill_dir = Some(next_non_empty_flag(&mut it, "--spill-dir")?)
                }
                "--session-id" => args.session_id = next_non_empty_flag(&mut it, "--session-id")?,
                "--import-legacy-session" => {
                    args.import_legacy_session =
                        Some(next_flag_value(&mut it, "--import-legacy-session")?)
                }
                "--repair-session" => args.repair_session = true,
                "--resume" => args.resume = true,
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

        let has_any_proxy_flags = !args.sandbox_allow_domains.is_empty()
            || !args.sandbox_allow_presets.is_empty()
            || !args.sandbox_credentials.is_empty()
            || args.sandbox_allow_advisory_proxy;

        if let Some(root) = args.sandbox_root.as_ref() {
            if workspace_explicit || args.workspace.is_none() || !args.extra_read_dirs.is_empty() {
                return Err("--sandbox owns its workspace and cannot be combined with --workspace, extra read directories or --no-tools".into());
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
            settings_path: self.settings_path.clone(),
            provider: Some(self.provider.name().to_string()),
            api: self.api.clone(),
            base_url: self.base_url.clone(),
            api_key_env: self.api_key_env.clone(),
            ca_cert_path: self.ca_cert_path.clone(),
            continue_latest: self.continue_latest,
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
    if let Some(spec) = preset_spec {
        for id in &spec.preload_models {
            models.insert(id.clone(), build_model_entry(id));
        }
    }

    if !models.contains_key(model) {
        models.insert(model.to_string(), build_model_entry(model));
    }
    for alias in extra_aliases {
        if !alias.trim().is_empty() && !models.contains_key(alias) {
            models.insert(alias.clone(), build_model_entry(alias));
        }
    }

    let mut providers = Map::new();
    providers.insert(provider_name.to_string(), Value::Object(provider_entry));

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
