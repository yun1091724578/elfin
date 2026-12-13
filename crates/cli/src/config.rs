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
    pub read_only: bool,
    pub settings_path: Option<String>,
    pub provider: Option<String>,
    pub api: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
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
            read_only: false,
            settings_path: None,
            provider: None,
            api: None,
            base_url: None,
            api_key_env: None,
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
            "read_only": { "type": "boolean" },
            "settings_path": { "type": ["string", "null"] },
            "provider": { "type": ["string", "null"] },
            "api": { "type": ["string", "null"] },
            "base_url": { "type": ["string", "null"] },
            "api_key_env": { "type": ["string", "null"] },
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
}

impl ProviderPreset {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deepseek" => Ok(Self::DeepSeek),
            "openai" => Ok(Self::OpenAi),
            "anthropic" => Ok(Self::Anthropic),
            other => Err(format!(
                "unknown provider `{other}` (expected deepseek, openai, or anthropic)"
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
        }
    }

    pub fn default_api(self) -> &'static str {
        crate::catalog::lookup_provider_preset(self.name())
            .map(|p| p.default_api.as_str())
            .unwrap_or("openai-completions")
    }

    pub fn default_base_url(self) -> &'static str {
        crate::catalog::lookup_provider_preset(self.name())
            .map(|p| p.default_base_url.as_str())
            .unwrap_or("")
    }

    pub fn default_model(self) -> &'static str {
        crate::catalog::lookup_provider_preset(self.name())
            .map(|p| p.default_model.as_str())
            .unwrap_or("")
    }

    pub fn default_api_key_env(self) -> &'static str {
        crate::catalog::lookup_provider_preset(self.name())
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
            settings_path: None,
            model: ProviderPreset::DeepSeek.default_model().to_string(),
            provider_explicit: false,
            model_explicit: false,
            system_prompt: "You are elfin, a concise AI coding agent. Use the mounted workspace tools to inspect files before answering questions about the repository.".to_string(),
            system_explicit: false,
            workspace: Some(".".to_string()),
            extra_read_dirs: Vec::new(),
            isolate_tools: false,
            sandbox_root:None,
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
        "  elfin [OPTIONS] [PROMPT...]\n\n",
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
        "  --provider <name>          deepseek (default) | openai | anthropic\n",
        "  --api <wire>               openai-completions | openai-responses | anthropic-messages\n",
        "  --base-url <url>           Override provider API base URL\n",
        "  --api-key <key>            API key string or ${ENV_VAR}\n",
        "  --api-key-env <VAR>        Environment variable name holding the API key\n",
        "  --model <id>               Model alias / ID\n",
        "  --system <prompt>          System prompt\n\n",
        "WORKSPACE & PROCESS ISOLATION OPTIONS:\n",
        "  --workspace <dir>          Mount tools@1 confined to <dir> (default: current directory '.')\n",
        "  --add-read-dir <dir>       Add an extra read-only directory for read_file/list_dir/search_files (repeatable)\n",
        "  --no-tools, --chat-only    Disable workspace tools (pure chat mode)\n",
        "  --init-sandbox <new-dir>   Create a dedicated offline workspace and install the tools worker\n",
        "  --sandbox <dir>            Run offline tools (Windows AppContainer or Linux Bubblewrap)\n",
        "  --sandbox-create DIR PROJECT FILE...     Provision a new workspace and import selected files\n",
        "  --sandbox-status DIR                     Inspect worker, pending changes, conflicts and recovery token\n",
        "  --sandbox-plan DIR [FILE...]             Review selected changes (default all changed tracked files)\n",
        "  --sandbox-apply DIR TOKEN                Apply a reviewed batch after rechecking every file\n",
        "  --sandbox-rollback DIR TOKEN             Undo a batch or recover interrupted publication\n",
        "  --sandbox-accept DIR TOKEN               Keep an applied batch as the new baseline, ending rollback\n",
        "  --sandbox-import DIR PROJECT FILE...     Snapshot explicit relative paths, using / separators\n",
        "  --sandbox-diff DIR [FILE]                List tracked changes or show the replacement hunk and token\n",
        "  --sandbox-apply DIR FILE TOKEN           Publish the exact reviewed version\n",
        "  --sandbox-rollback DIR FILE TOKEN        Restore the baseline if the project is unchanged\n",
        "  --sandbox-fetch DIR HTTPS_URL SHA256 FILE  Import one pinned artifact, never overwrite\n",
        "  --isolate-tools            Run tools@1 in an isolated worker subprocess (fault-domain isolation)\n",
        "  --enable-shell             Allow shell tool execution when --workspace is set (default)\n",
        "  --commit-base <hash>       Observe Git status after tests for a requested commit (full starting hash)\n",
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
        if it.peek().is_some_and(|f| f.starts_with("--sandbox-")) {
            return crate::sandbox_command::parse(it.collect())
                .map(CliParseOutcome::SandboxCommand);
        }
        let mut workspace_explicit = false;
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
                    let p = next_flag_value(&mut it, "--settings")?;
                    if p.trim().is_empty() {
                        return Err("--settings must not be empty".to_string());
                    }
                    args.settings_path = Some(p);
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
                    let key = next_flag_value(&mut it, "--api-key")?;
                    if key.trim().is_empty() {
                        return Err("--api-key must not be empty".to_string());
                    }
                    args.api_key = Some(key);
                    args.api_key_env = None;
                    args.api_key_explicit = true;
                }
                "--api-key-env" => {
                    let var = next_flag_value(&mut it, "--api-key-env")?;
                    if var.trim().is_empty() {
                        return Err("--api-key-env must not be empty".to_string());
                    }
                    args.api_key_env = Some(var);
                    args.api_key = None;
                    args.api_key_explicit = false;
                }
                "--model" => {
                    let m = next_flag_value(&mut it, "--model")?;
                    if m.trim().is_empty() {
                        return Err("--model must not be empty".to_string());
                    }
                    args.model = m;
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
                    let path = next_flag_value(&mut it, "--audit-log")?;
                    if path.trim().is_empty() {
                        return Err("--audit-log must not be empty".to_string());
                    }
                    args.audit_log_path = Some(path);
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
                    let dir = next_flag_value(&mut it, "--spill-dir")?;
                    if dir.trim().is_empty() {
                        return Err("--spill-dir must not be empty".to_string());
                    }
                    args.spill_dir = Some(dir);
                }
                "--session-id" => {
                    let sid = next_flag_value(&mut it, "--session-id")?;
                    if sid.trim().is_empty() {
                        return Err("--session-id must not be empty".to_string());
                    }
                    args.session_id = sid;
                }
                "--import-legacy-session" => {
                    args.import_legacy_session =
                        Some(next_flag_value(&mut it, "--import-legacy-session")?)
                }
                "--repair-session" => args.repair_session = true,
                "--resume" => args.resume = true,
                "--continue" | "-c" => args.continue_latest = true,
                "--max-turns" => {
                    let raw = next_flag_value(&mut it, "--max-turns")?;
                    let n = raw
                        .parse::<u32>()
                        .map_err(|_| format!("invalid `--max-turns` `{raw}`"))?;
                    if n == 0 {
                        return Err("--max-turns must be >= 1".to_string());
                    }
                    args.max_turns = Some(n);
                }
                "--max-tool-calls" => {
                    let raw = next_flag_value(&mut it, "--max-tool-calls")?;
                    let n = raw
                        .parse::<u32>()
                        .map_err(|_| format!("invalid `--max-tool-calls` `{raw}`"))?;
                    if n == 0 {
                        return Err("--max-tool-calls must be >= 1".to_string());
                    }
                    args.max_tool_calls = Some(n);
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
                    args.prompts.push(other.to_string());
                }
            }
        }

        if let Some(root) = args.sandbox_root.as_ref() {
            if workspace_explicit || args.workspace.is_none() || !args.extra_read_dirs.is_empty() {
                return Err("--sandbox owns its workspace and cannot be combined with --workspace, extra read directories or --no-tools".into());
            }
            args.workspace = Some(
                std::path::Path::new(root)
                    .join("work")
                    .to_string_lossy()
                    .into_owned(),
            );
            args.isolate_tools = true;
        }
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
            read_only: self.read_only,
            settings_path: self.settings_path.clone(),
            provider: Some(self.provider.name().to_string()),
            api: self.api.clone(),
            base_url: self.base_url.clone(),
            api_key_env: self.api_key_env.clone(),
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
    build_provider_config_value(
        args.provider,
        api,
        base_url,
        api_key.as_deref(),
        &args.model,
        &[],
    )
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
            if emit_per_model_image_compat {
                m.insert(
                    "compat".to_string(),
                    json!({ "supports_image_input": spec.supports_image_input }),
                );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_cli_never_downgrades_to_local_execution() {
        let parse = |args: &[&str]| CliArgs::parse_from(args.iter().map(|x| x.to_string()));
        assert!(matches!(
            parse(&["--init-sandbox", "new"]),
            Ok(CliParseOutcome::InitSandbox(_))
        ));
        let CliParseOutcome::Run(args) = parse(&["--sandbox", "project"]).unwrap() else {
            panic!()
        };
        assert!(args.isolate_tools && args.to_plugin_config().sandboxed);
        assert_eq!(
            args.workspace.map(std::path::PathBuf::from),
            Some(std::path::Path::new("project").join("work"))
        );
        for input in [
            &["--init-sandbox", "new", "prompt"][..],
            &["--workspace", ".", "--sandbox", "project"],
            &["--sandbox", "project", "--workspace", "."],
            &["--sandbox", "project", "--no-tools"],
            &["--sandbox", "project", "--sandbox", "project"],
        ] {
            assert!(parse(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn parse_cli_args_presets_and_validation() {
        assert_eq!(CliArgs::default().workspace, Some(".".to_string()));
        assert!(CliArgs::default().enable_shell);
        assert_eq!(
            CliArgs::default().permission_mode,
            elfin_ir::PermissionMode::Auto
        );

        let CliParseOutcome::Run(bypass_args) =
            CliArgs::parse_from(["--dangerously-skip-permissions".into()]).expect("parse bypass")
        else {
            panic!("expected Run outcome");
        };
        assert_eq!(
            bypass_args.permission_mode,
            elfin_ir::PermissionMode::BypassPermissions
        );

        let CliParseOutcome::Run(edits_args) =
            CliArgs::parse_from(["--permission-mode".into(), "accept-edits".into()])
                .expect("parse accept-edits")
        else {
            panic!("expected Run outcome");
        };
        assert_eq!(
            edits_args.permission_mode,
            elfin_ir::PermissionMode::AcceptEdits
        );

        let parsed = CliArgs::parse_from([
            "--provider".into(),
            "openai".into(),
            "--tui".into(),
            "--workspace".into(),
            ".".into(),
            "--isolate-tools".into(),
            "-p".into(),
            "hello".into(),
        ])
        .expect("parse valid args");

        let CliParseOutcome::Run(args) = parsed else {
            panic!("expected Run outcome");
        };
        assert_eq!(args.provider, ProviderPreset::OpenAi);
        assert_eq!(args.model, "gpt-4o");
        assert_eq!(args.mode, UiMode::Tui);
        assert!(args.isolate_tools);
        assert_eq!(args.prompts, vec!["hello"]);

        let CliParseOutcome::Run(no_tools) =
            CliArgs::parse_from(["--no-tools".into()]).expect("parse --no-tools")
        else {
            panic!("expected Run outcome");
        };
        assert!(no_tools.workspace.is_none());
        assert_eq!(
            no_tools.system_prompt,
            "You are elfin, a concise, helpful AI assistant."
        );

        let missing_ws = CliArgs::parse_from(["--isolate-tools".into(), "--no-tools".into()]);
        assert!(missing_ws.is_err());

        let missing_sdir = CliArgs::parse_from(["--repair-session".into()]);
        assert!(missing_sdir.is_err());
    }

    #[test]
    fn ui_mode_resolution_respects_tty_and_json() {
        assert_eq!(
            resolve_ui_mode(UiMode::Auto, true, false, false),
            ResolvedUiMode::Tui
        );
        assert_eq!(
            resolve_ui_mode(UiMode::Auto, false, false, false),
            ResolvedUiMode::Cli
        );
        assert_eq!(
            resolve_ui_mode(UiMode::Auto, true, true, false),
            ResolvedUiMode::Cli
        );
        assert_eq!(
            resolve_ui_mode(UiMode::Tui, true, true, true),
            ResolvedUiMode::Json
        );
    }

    #[test]
    fn config_validation_rejects_empty_session_or_model() {
        let bad_sid = CliPluginConfig {
            session_id: "   ".to_string(),
            ..CliPluginConfig::default()
        };
        assert!(validate_cli_config(&bad_sid).is_err());

        let bad_model = CliPluginConfig {
            model: Some(" ".to_string()),
            ..CliPluginConfig::default()
        };
        assert!(validate_cli_config(&bad_model).is_err());
        assert!(validate_cli_config(&CliPluginConfig::default()).is_ok());
    }

    #[test]
    fn build_provider_config_interpolates_custom_env_and_omits_default_key() {
        let default_args = CliArgs::default();
        let cfg = build_provider_config(&default_args);
        assert_eq!(cfg["default_model"], "deepseek-flash");
        assert!(cfg["providers"]["deepseek"].get("api_key").is_none());
        assert_eq!(
            cfg["providers"]["deepseek"]["api_key_env"],
            "DEEPSEEK_API_KEY"
        );

        let custom_relay_args = CliArgs {
            base_url: Some("https://relay.example.com/v1".to_string()),
            ..CliArgs::default()
        };
        let relay_cfg = build_provider_config(&custom_relay_args);
        assert!(relay_cfg["providers"]["deepseek"].get("api_key").is_none());
        assert!(
            relay_cfg["providers"]["deepseek"]
                .get("api_key_env")
                .is_none(),
            "custom gateway must never inherit official preset api_key_env"
        );

        let custom_args = CliArgs {
            provider: ProviderPreset::Anthropic,
            model: "claude-sonnet-4-20250514".to_string(),
            api_key_env: Some("MY_CUSTOM_KEY".to_string()),
            ..CliArgs::default()
        };
        let custom_cfg = build_provider_config(&custom_args);
        assert_eq!(
            custom_cfg["providers"]["anthropic"]["api_key"],
            "${MY_CUSTOM_KEY}"
        );
        assert_eq!(
            custom_cfg["providers"]["anthropic"]["api"],
            "anthropic-messages"
        );
    }

    #[test]
    fn build_provider_config_populates_reasoning_max_tokens_and_nonzero_cost() {
        let cfg = build_provider_config(&CliArgs::default());
        for model_id in ["deepseek-flash", "deepseek-v4-pro", "deepseek-reasoner"] {
            let entry = &cfg["models"][model_id];
            let max_tokens = entry["max_tokens"].as_u64().expect("max_tokens");
            assert!(
                max_tokens >= 8192,
                "{model_id} max_tokens={max_tokens} should be >= 8192"
            );
            assert!(
                entry["cost"]["input"].as_f64().unwrap_or(0.0) > 0.0,
                "{model_id} should have non-zero input cost"
            );
            assert!(
                entry["cost"]["output"].as_f64().unwrap_or(0.0) > 0.0,
                "{model_id} should have non-zero output cost"
            );
        }
        assert!(
            cfg["providers"]["deepseek"]["compat"]["supports_image_input"].is_null(),
            "supports_image_input should be per-model so multimodal DeepSeek models are not blocked"
        );
        assert_eq!(
            cfg["models"]["deepseek-chat"]["compat"]["supports_image_input"],
            false
        );
        assert_eq!(
            cfg["models"]["deepseek-reasoner"]["compat"]["supports_image_input"],
            false
        );
        assert_ne!(
            cfg["models"]["deepseek-v4.1-flash"]["compat"]["supports_image_input"],
            false
        );

        // End-to-end: deserialize through ProviderPluginConfig + ProviderService::apply_config
        // to verify per-model compat merges onto DeepSeek provider compat rather than wiping it.
        let parsed: elfin_provider::ProviderPluginConfig =
            serde_json::from_value(cfg).expect("valid ProviderPluginConfig");
        let svc = elfin_provider::ProviderService::new().expect("provider service");
        svc.apply_config(&parsed).expect("apply_config");
        let flash = svc
            .resolve_model(&"deepseek-v4.1-flash".into())
            .expect("deepseek-v4.1-flash");
        let flash_compat = flash.compat.expect("flash compat");
        assert!(!flash_compat.supports_developer_role);
        assert!(!flash_compat.supports_store);
        assert!(!flash_compat.supports_strict_tools);
        assert_eq!(
            flash_compat.thinking_format,
            elfin_ir::ThinkingFormat::ReasoningContent
        );
        assert_eq!(
            flash_compat.max_tokens_field,
            elfin_ir::MaxTokensField::MaxTokens
        );
        assert!(flash_compat.supports_image_input);

        let reasoner = svc
            .resolve_model(&"deepseek-reasoner".into())
            .expect("deepseek-reasoner");
        let r_compat = reasoner.compat.expect("reasoner compat");
        assert!(!r_compat.supports_developer_role);
        assert_eq!(
            r_compat.thinking_format,
            elfin_ir::ThinkingFormat::ReasoningContent
        );
        assert!(!r_compat.supports_image_input);
    }
}
