//! CLI help text extracted from `config.rs` to keep modules concise and strictly acyclic.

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
        "  --reasoning <level>        Reasoning effort: default | off | minimal | low | medium | high | xhigh | max\n",
        "                             (alias: --reasoning-effort; `off` suppresses thinking, `default` uses model default)\n",
        "  --system <prompt>          System prompt\n\n",
        "WORKSPACE & PROCESS ISOLATION OPTIONS:\n",
        "  --workspace <dir>          Set the tools@1 working directory (default: current directory '.')\n",
        "  --add-read-dir <dir>       Add an extra read-only directory for read_file/list_dir/search_files (repeatable)\n",
        "  --add-write-dir <dir>      Add an extra writable directory for file tools & OS sandbox (alias: --sandbox-write-dir, repeatable)\n",
        "  --access <tier>            read-only | standard | full | full-bypass\n",
        "                             Interactive default: full-bypass (host access, no normal approvals).\n",
        "                             Scripted/JSON default: standard (workspace sandbox, auto).\n",
        "  --full-access              Disable OS sandbox and allow host paths/toolchains (alias for --access full)\n",
        "                             Conflicting access flags are rejected. --no-shell remains in effect.\n",
        "                             Worker and MCP process boundaries require a restart to change.\n",
        "  --no-tools, --chat-only    Disable workspace tools (pure chat mode)\n",
        "  --no-web                   Disable web_search and web_fetch tools (web@1 plugin)\n",
        "  --system-proxy             Opt in to inheriting ambient HTTP(S)_PROXY / OS system proxy for web@1 (default: off)\n",
        "  --no-hooks                 Disable user and project lifecycle hooks (hooks@1 plugin)\n",
        "  --no-skills                Disable progressive-disclosure Agent Skills (skills@1 plugin)\n",
        "  --sandbox-mode <mode>      OS sandbox mode: workspace | off\n",
        "  --require-offline-tools    Require full workspace isolation before JSON evaluation (--access standard --no-web)\n",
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
        "  --ask-for-approval <policy> on-request (user review) | never (deny review requests)\n",
        "  --approvals-reviewer <who> user | auto_review (Auto only, deny on uncertainty)\n",
        "                             auto_review rechecks the current request with the run model.\n",
        "  --deny-approval <kinds>    Reject prompts by type: sandbox,rule,mcp,network,tool\n",
        "  --permission-mode <mode>   Permission mode: auto | accept-edits | bypass\n",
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
        "  --session-id <id>          Pin an explicit session ID (default: fresh session per launch)\n",
        "  --repair-session           Repair torn trailing JSONL line before running\n",
        "  -r, --resume[=<id>]        Open interactive session picker (or resume <id>)\n",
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

pub fn cli_config_schema() -> String {
    serde_json::json!({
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
            "reasoning": {
                "type": ["string", "null"],
                "enum": ["off", "minimal", "low", "medium", "high", "xhigh", "max", null]
            },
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
            "access_profile": { "type": "string", "enum": ["read_only", "standard", "full_access", "full_access_bypass"] },
            "settings_path": { "type": ["string", "null"] },
            "provider": { "type": ["string", "null"] },
            "api": { "type": ["string", "null"] },
            "base_url": { "type": ["string", "null"] },
            "connection_overridden_by_cli": { "type": "boolean" },
            "api_key_env": { "type": ["string", "null"] },
            "ca_cert_path": { "type": ["string", "null"] },
            "continue_latest": { "type": "boolean" },
            "resume_picker": { "type": "boolean" }
        }
    })
    .to_string()
}

const ELFIN_LOGO_ROWS: &[(&str, &str)] = &[
    ("   ⣰⣚⣛⡳⢦⣄     ⣠⢞⠳⣄", "   BBBBBB     BBBB"),
    ("   ⢿ ⠈⠑⠢⡈⠓⢦⡀ ⣰⢇⠈⡆⢹⡄", "   B BBBBBBB BBBBBB"),
    ("   ⠸⣯⡑⠒⠤⣈⠢⡑⠳⣴⠣⡌⠆⢱⢸⡇", "   BBBBBBBGBBBBBBBB"),
    (
        "    ⡿⡏⠉⠒⠮⣑⠜⠮⣜⣆⠘⡞⠉⢧⡇     ⣀⣀⣀⣀⣀⣀ ⠠⣴⡆  ⢀⡴⠒⢶⡆",
        "    BBBBBBGGGBBBBBB     TTTTTT TTT  TTTTT",
    ),
    (
        "   ⢀⡏⣏⠑⠒⠢⢬⣃ ⠈⠞⣧⡇ ⢸⡇     ⠈⣿⡏⠉⠉⢻  ⣿⡇  ⣾⠁  ⢾⠆",
        "   BBBBBBBG GBBB BB     TTTTTT  TT  TT  TT",
    ),
    (
        "    ⢧⢋⠑⠒⠒⠤⢌⣣⡀ ⢻⣽ ⣿⠁⣠⠆⣀   ⣿⣇⣀⣀⡄  ⣿⡇ ⣤⣿⣤⣤⢀⣤⡄⢀⣠⣤⣠⡴⣦⣄",
        "    BBBBBBBGG BB BBBBB   TTTTT  TT TTTTTTTTTTTTTT",
    ),
    (
        "    ⣀⣽⣿⠯⠥⣶⣦⣌⡙⢄⠸⣿⣰⢧⣮⠖⠉⠁   ⣿⡏⠉⠙⠇  ⣿⡇  ⣿   ⣿⡇  ⣿⠁ ⢸⣿",
        "    BBBBBBBBGGGBBBBBBB   TTTTT  TT  T   TT  TT TT",
    ),
    (
        "  ⢀⣞⣝⣉⣉⣉⣑⣲⣤⣉⣻⣮⣦⣿⣿⡾       ⣿⡇  ⢠⡆ ⣿⡇  ⣿   ⣿⡇  ⣿  ⢸⣿",
        "  BBBBBBBBBBBBGBBB       TT  TT TT  T   TT  T  TT",
    ),
    (
        "  ⣾⣭⠤⠤⢒⡖⠉ ⣀⡤⢤⣽⡿⣣⠟       ⠛⠛⠛⠛⠛⠛⠁⠐⠛⠛ ⠚⠛⠛⠂⠐⠛⠛⠂⠚⠛⠓ ⠚⠛⠃",
        "  BBBBBBB BBBBBBB       TTTTTTTTTT TTTTTTTTTTT TTT",
    ),
    (" ⢀⣿⡤⠒⢋⡥⠋⡩⢋⡥⡪⣫⣿⠚⠁", " BBBBBBBBBBBBBBB"),
    ("⠴⠿⠳⣄⠔⠋⣠⠊⡠⢋⡴⣻⡵⠃", "BBBBBBBBBBBBBB"),
    ("   ⠉⠲⣼⣡⡴⠞⠉ ⠈", "   BBBBBBB B"),
];

pub fn render_logo(color_enabled: bool) -> String {
    startup_logo(color_enabled, usize::MAX)
}

pub(crate) fn startup_logo(color_enabled: bool, cols: usize) -> String {
    if cols < 26 {
        return String::new();
    }
    let mut out = String::new();
    for &(row, mask) in ELFIN_LOGO_ROWS {
        let row = if cols < 54 {
            // The original mask marks the lettering separately from the butterfly.
            row[..row
                .char_indices()
                .nth(mask.find('T').unwrap_or(mask.len()))
                .map_or(row.len(), |(i, _)| i)]
                .trim_end()
        } else {
            row
        };
        out.push_str("  ");
        if !color_enabled {
            out.push_str(row);
            out.push('\n');
            continue;
        }
        let mut active: Option<&'static str> = None;
        for (ch, tag) in row.chars().zip(mask.chars()) {
            let next = match tag {
                'B' => Some("36"),
                'G' => Some("33"),
                'T' => Some("1"),
                _ => None,
            };
            if next != active {
                if active.is_some() {
                    out.push_str("\x1b[0m");
                }
                if let Some(code) = next {
                    out.push_str("\x1b[");
                    out.push_str(code);
                    out.push('m');
                }
                active = next;
            }
            out.push(ch);
        }
        if active.is_some() {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for esc in chars.by_ref() {
                    if esc == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn elfin_logo_rows_align_and_render_cleanly() {
        for &(row, mask) in ELFIN_LOGO_ROWS {
            assert_eq!(row.chars().count(), mask.chars().count());
        }
        let plain = render_logo(false);
        assert!(!plain.contains("\x1b["));
        assert_eq!(plain.lines().count(), 12);

        let colored = render_logo(true);
        assert!(colored.contains("\x1b[36m"));
        assert!(colored.contains("\x1b[33m"));
        assert!(colored.contains("\x1b[1m"));
        assert!(colored.contains("\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);
    }
}
