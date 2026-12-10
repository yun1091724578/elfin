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
            show_thinking: true,
            show_metrics: true,
            color: true,
            json_output: false,
            workspace_label: None,
            isolated_tools: false,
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
        match self {
            Self::DeepSeek => "openai-completions",
            Self::OpenAi => "openai-responses",
            Self::Anthropic => "anthropic-messages",
        }
    }

    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::DeepSeek => "https://api.deepseek.com/v1",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek-flash",
            Self::OpenAi => "gpt-4o",
            Self::Anthropic => "claude-sonnet-4-20250514",
        }
    }

    pub fn default_api_key_env(self) -> &'static str {
        match self {
            Self::DeepSeek => "DEEPSEEK_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
        }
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
    pub enable_shell: bool,
    pub read_only: bool,
    pub permission_mode: elfin_ir::PermissionMode,
    pub session_dir: Option<String>,
    pub ephemeral_session: bool,
    pub session_id: String,
    pub repair_session: bool,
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
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            mode: UiMode::Auto,
            json_output: false,
            color: true,
            show_thinking: true,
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
            enable_shell: true,
            read_only: false,
            permission_mode: elfin_ir::PermissionMode::Auto,
            session_dir: None,
            ephemeral_session: false,
            session_id: DEFAULT_SESSION_ID.to_string(),
            repair_session: false,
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
        "  --isolate-tools            Run tools@1 in an isolated worker subprocess (fault-domain isolation)\n",
        "  --enable-shell             Allow shell tool execution when --workspace is set (default)\n",
        "  --no-shell                 Disable shell tool\n",
        "  --read-only                Read-only inspection mode (hide write/shell tools)\n",
        "  --permission-mode <mode>   Permission mode: auto (default) | accept-edits | bypass\n",
        "  --dangerously-skip-permissions\n",
        "                             Skip approval prompts (alias for --permission-mode bypass)\n",
        "  --approve-writes           Alias for --permission-mode accept-edits\n",
        "  --dangerously-allow-all    Legacy alias for --permission-mode bypass\n\n",
        "SESSION & EXECUTION OPTIONS:\n",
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
        "  --max-cost-usd <USD>       Optional hard USD cost cap per run\n",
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
        let mut it = iter.into_iter();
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
                "--workspace" => args.workspace = Some(next_flag_value(&mut it, "--workspace")?),
                "--add-read-dir" => args
                    .extra_read_dirs
                    .push(next_flag_value(&mut it, "--add-read-dir")?),
                "--no-tools" | "--chat-only" => args.workspace = None,
                "--isolate-tools" => args.isolate_tools = true,
                "--enable-shell" => args.enable_shell = true,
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

        if args.workspace.is_none() && !system_explicit {
            args.system_prompt = "You are elfin, a concise, helpful AI assistant.".to_string();
        }
        if args.isolate_tools && args.workspace.is_none() {
            return Err("--isolate-tools cannot be combined with --no-tools".to_string());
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

fn format_clean_workspace_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/")
}

pub fn build_dynamic_workspace_system_prompt(
    workspace: &str,
    enable_shell: bool,
    read_only: bool,
) -> String {
    build_dynamic_workspace_system_prompt_with_read_dirs(workspace, &[], enable_shell, read_only)
}

pub fn build_dynamic_workspace_system_prompt_with_read_dirs(
    workspace: &str,
    extra_read_dirs: &[String],
    enable_shell: bool,
    read_only: bool,
) -> String {
    build_dynamic_workspace_system_prompt_with_hints(
        workspace,
        extra_read_dirs,
        &[],
        enable_shell,
        read_only,
    )
}

pub fn build_dynamic_workspace_system_prompt_with_hints(
    workspace: &str,
    extra_read_dirs: &[String],
    tool_hints: &[String],
    enable_shell: bool,
    read_only: bool,
) -> String {
    let root =
        std::fs::canonicalize(workspace).unwrap_or_else(|_| std::path::PathBuf::from(workspace));
    let clean_ws = format_clean_workspace_path(&root);
    let clean_extras: Vec<String> = extra_read_dirs
        .iter()
        .filter_map(|d| {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                return None;
            }
            let p = std::fs::canonicalize(trimmed)
                .unwrap_or_else(|_| std::path::PathBuf::from(trimmed));
            Some(format_clean_workspace_path(&p))
        })
        .collect();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let shell_note = if cfg!(windows) {
        if enable_shell {
            "cmd.exe (enabled)"
        } else {
            "disabled (use file/search tools)"
        }
    } else if enable_shell {
        "sh (enabled)"
    } else {
        "disabled (use file/search tools)"
    };
    let mode_note = if read_only { "read-only" } else { "read-write" };

    let mut rules: Vec<String> = Vec::new();
    let mut push_unique = |rule: &str| {
        let trimmed = rule.trim();
        if !trimmed.is_empty() && !rules.iter().any(|r| r == trimmed) {
            rules.push(trimmed.to_string());
        }
    };
    push_unique(
        "Inspect relevant files with search_files, read_file, or list_dir before answering or editing; never guess file contents.",
    );
    push_unique(
        "Prefer dedicated file/search tools over shell for listing, searching, and reading files.",
    );
    push_unique(
        "Use workspace-relative paths for all tool calls and cite file paths clearly in responses.",
    );
    if !tool_hints.is_empty() {
        for hint in tool_hints {
            push_unique(hint);
        }
    } else if !read_only {
        push_unique(
            "Choose the right edit tool: use edit_file (batching multiple changes to one file in edits[]) for targeted edits, apply_patch for atomic multi-file changes, and write_file for creating or replacing a whole file.",
        );
    }
    if !read_only {
        push_unique(
            "Keep edits minimal and scoped to the user's request without touching unrelated code.",
        );
        if enable_shell {
            push_unique(
                "After making code changes, run the narrowest relevant check or test to verify your edits before concluding.",
            );
        }
    }
    push_unique("Be concise and factual; report blockers or verification failures directly.");

    let rules_block = rules
        .into_iter()
        .map(|r| format!("- {r}"))
        .collect::<Vec<_>>()
        .join("\n");

    let extra_env_line = if clean_extras.is_empty() {
        String::new()
    } else {
        format!("\nextra_read_dirs={}", clean_extras.join(", "))
    };

    let mut prompt = format!(
        "You are elfin, a concise, high-precision AI coding agent.\n\n\
         <environment>\n\
         os={os}/{arch}\n\
         shell={shell_note}\n\
         mode={mode_note}\n\
         workspace={clean_ws}{extra_env_line}\n\
         </environment>\n\n\
         <rules>\n\
         {rules_block}\n\
         </rules>"
    );

    // Load at most ONE project instruction file per workspace root in strict priority order
    // (`AGENTS.override.md > AGENTS.md > CLAUDE.md`) to avoid duplicating mirrored instructions.
    for name in ["AGENTS.override.md", "AGENTS.md", "CLAUDE.md"] {
        if let Some(doc) = read_bounded_instruction_file(&root.join(name), 4096) {
            prompt.push_str(&format!(
                "\n\n<project_context>\n<project_instructions path=\"{name}\">\n{doc}\n</project_instructions>\n</project_context>"
            ));
            break;
        }
    }
    prompt
}

fn read_bounded_instruction_file(path: &std::path::Path, max_bytes: usize) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_string());
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}\n[truncated]", &trimmed[..end]))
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

    let mut provider_entry = Map::new();
    provider_entry.insert("api".to_string(), json!(api));
    provider_entry.insert("base_url".to_string(), json!(base_url));
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        provider_entry.insert("api_key".to_string(), json!(key));
    }
    if preset == ProviderPreset::DeepSeek && api == "openai-completions" {
        provider_entry.insert(
            "compat".to_string(),
            json!({
                "supports_store": false,
                "supports_developer_role": false,
                "supports_reasoning_effort": false,
                "supports_usage_in_streaming": true,
                "max_tokens_field": "max_tokens",
                "thinking_format": "reasoning_content",
                "supports_strict_tools": false,
                "supports_image_input": false
            }),
        );
    }

    let build_model_entry = |id: &str| -> Value {
        let mut m = Map::new();
        m.insert("id".to_string(), json!(id));
        m.insert("provider".to_string(), json!(provider_name));
        if let Some(spec) = elfin_ir::lookup_known_model(id) {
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
        } else {
            let max_tokens = elfin_ir::default_max_tokens_for_model(id, false);
            m.insert("max_tokens".to_string(), json!(max_tokens));
        }
        Value::Object(m)
    };

    let mut models = Map::new();
    if preset == ProviderPreset::DeepSeek {
        for id in [
            "deepseek-flash",
            "deepseek-v4-pro",
            "deepseek-chat",
            "deepseek-reasoner",
        ] {
            models.insert(id.to_string(), build_model_entry(id));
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
        assert_eq!(
            cfg["providers"]["deepseek"]["compat"]["supports_image_input"],
            false
        );
    }

    #[test]
    fn dynamic_workspace_system_prompt_is_structured_cache_stable_and_deduplicates_instructions() {
        let dir = std::env::temp_dir().join(format!("elfin_cli_dyn_prompt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).expect("create .git");
        std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/feat/batch4\n").expect("write HEAD");
        std::fs::write(dir.join("AGENTS.md"), "Always run xtask test.").expect("write AGENTS");
        std::fs::write(dir.join("CLAUDE.md"), "Keep edits minimal.").expect("write CLAUDE");

        let prompt = build_dynamic_workspace_system_prompt(&dir.to_string_lossy(), true, false);
        assert!(prompt.contains("<environment>"), "{prompt}");
        assert!(prompt.contains("mode=read-write"), "{prompt}");
        assert!(prompt.contains("<rules>"), "{prompt}");
        assert!(prompt.contains("apply_patch"), "{prompt}");
        // Prefix cache stability: never embed volatile Git HEAD or Windows `\\?\` verbatim prefix.
        assert!(!prompt.contains("Git HEAD"), "{prompt}");
        assert!(!prompt.contains(r"\\?\"), "{prompt}");
        // Priority deduplication: AGENTS.md shadows CLAUDE.md (never inject both).
        assert!(
            prompt.contains("<project_instructions path=\"AGENTS.md\">\nAlways run xtask test."),
            "{prompt}"
        );
        assert!(!prompt.contains("CLAUDE.md"), "{prompt}");

        // AGENTS.override.md shadows AGENTS.md.
        std::fs::write(dir.join("AGENTS.override.md"), "Local override rule.")
            .expect("write override");
        let overridden = build_dynamic_workspace_system_prompt(&dir.to_string_lossy(), false, true);
        assert!(overridden.contains("mode=read-only"), "{overridden}");
        assert!(
            overridden.contains(
                "<project_instructions path=\"AGENTS.override.md\">\nLocal override rule."
            ),
            "{overridden}"
        );
        assert!(!overridden.contains("AGENTS.md"), "{overridden}");

        // Dynamic tool hints aggregate and deduplicate cleanly into `<rules>`.
        let hints = vec![
            "Use custom_lint before committing.".to_string(),
            "Use custom_lint before committing.".to_string(),
            "Use apply_patch for multi-file edits.".to_string(),
        ];
        let with_hints = build_dynamic_workspace_system_prompt_with_hints(
            &dir.to_string_lossy(),
            &[],
            &hints,
            true,
            false,
        );
        assert_eq!(
            with_hints
                .matches("Use custom_lint before committing.")
                .count(),
            1,
            "{with_hints}"
        );
        assert!(
            with_hints.contains("- Use apply_patch for multi-file edits."),
            "{with_hints}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
