use crate::config::UiMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsCommand {
    Menu,
    Show,
    Setup,
    SetBaseUrl(String),
    SetApiKey(String),
    SetModel(String),
    SetProvider(String),
    SetApi(String),
    ClearApiKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashCommand {
    Help,
    Exit,
    New,
    Reset,
    Sessions,
    Resume(Option<String>),
    Switch(String),
    Fork(String),
    Delete(String),
    Compact,
    Shell,
    Copy,
    LocalShell { cmd: String, inject_context: bool },
    Reasoning(Option<String>),
    Model(Option<String>),
    Settings(SettingsCommand),
    Expand(Option<String>),
    ToggleThinking,
    Permissions(Option<String>),
    SwitchMode(UiMode),
    Clear,
    Image { path: String, prompt: String },
    Unknown(String),
}

pub const SLASH_COMMAND_CATALOG: &[(&str, &str)] = &[
    ("/help", "Show slash command help"),
    ("/settings", "Interactive settings menu"),
    ("/settings show", "Print current settings"),
    ("/settings setup", "Setup base_url, api_key, model"),
    (
        "/permissions",
        "Switch permission mode (auto|accept-edits|bypass)",
    ),
    ("/model", "Interactive model picker (or /model <id>)"),
    ("/resume", "Interactive session picker (or /resume <id>)"),
    ("/copy", "Copy last assistant reply to clipboard"),
    (
        "/expand",
        "Inspect collapsed thinking/tool steps (click or /expand <id|all>)",
    ),
    ("/thinking", "Toggle inline thinking expansion"),
    ("/mode ", "Switch UI mode (tui|cli|auto)"),
    ("/clear", "Clear screen and redraw header"),
    ("/image ", "Attach local image"),
    ("/sessions", "List sessions"),
    ("/switch ", "Switch active session ID"),
    ("/fork ", "Fork current session"),
    ("/delete ", "Delete a session"),
    ("/compact", "Compact current session history"),
    ("/shell", "Toggle workspace shell tool"),
    ("/reasoning ", "Set reasoning effort (off|low|medium|high)"),
    ("/new", "Start a fresh task and keep the old session"),
    ("/reset", "Reset current session"),
    ("/exit", "Exit elfin"),
];

pub fn help_text() -> &'static str {
    concat!(
        "Slash commands:\n",
        "  /help                           Show this help\n",
        "  /settings                       Interactive settings menu\n",
        "  /settings setup                 Interactive wizard (base_url, api_key, model)\n",
        "  /settings base_url <url>        Set and persist base_url\n",
        "  /settings api_key <key>         Set and persist api_key (or ${ENV_VAR})\n",
        "  /settings model <id>            Set and persist default model\n",
        "  /settings provider <name>       Set provider (deepseek|openai|anthropic)\n",
        "  /settings api <wire>            Set wire api\n",
        "  /settings clear_key             Clear saved api_key\n",
        "  /permissions [mode]             Open permission picker or set auto|accept-edits|bypass\n",
        "  /model [id]                     Open model selector or switch to <id>\n",
        "  /resume [id]                    Open session selector or switch to <id>\n",
        "  /copy                           Copy last assistant reply to clipboard\n",
        "  !<cmd>                          Run local shell command & attach output to next turn\n",
        "  !!<cmd>                         Run local shell command (local output only)\n",
        "  /expand [id|all]                Open clickable thinking/tool inspector (or Ctrl+O) or print item\n",
        "  /thinking                       Toggle inline thinking expansion (collapsed by default)\n",
        "  /mode <tui|cli|auto>            Switch UI mode\n",
        "  /clear                          Clear screen and redraw header\n",
        "  /image <path> [text]            Attach a local image with optional prompt\n",
        "  /sessions                       List sessions\n",
        "  /switch <id>                    Switch active session\n",
        "  /fork <new_id>                  Fork current session\n",
        "  /delete <id>                    Delete a session\n",
        "  /compact                        Compact current session history\n",
        "  /shell                          Toggle workspace shell tool\n",
        "  /reasoning [off|low|med|high]   Inspect or set reasoning effort\n",
        "  /new                            Start a fresh task and keep the old session\n",
        "  /reset                          Reset current session\n",
        "  /exit, /quit                    Exit elfin",
    )
}

pub fn parse_slash_command(line: &str) -> Option<SlashCommand> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("!!") {
        let cmd = rest.trim();
        if !cmd.is_empty() {
            return Some(SlashCommand::LocalShell {
                cmd: cmd.to_string(),
                inject_context: false,
            });
        }
        return Some(SlashCommand::Unknown("usage: !!<command>".to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix('!') {
        let cmd = rest.trim();
        if !cmd.is_empty() {
            return Some(SlashCommand::LocalShell {
                cmd: cmd.to_string(),
                inject_context: true,
            });
        }
        return Some(SlashCommand::Unknown("usage: !<command>".to_string()));
    }
    if !trimmed.starts_with('/') {
        return None;
    }
    if trimmed == "/help" || trimmed == "/?" {
        return Some(SlashCommand::Help);
    }
    if trimmed == "/exit" || trimmed == "/quit" {
        return Some(SlashCommand::Exit);
    }
    if trimmed == "/new" {
        return Some(SlashCommand::New);
    }
    if trimmed == "/reset" {
        return Some(SlashCommand::Reset);
    }
    if trimmed == "/sessions" {
        return Some(SlashCommand::Sessions);
    }
    if trimmed == "/resume" {
        return Some(SlashCommand::Resume(None));
    }
    if let Some(target_id) = trimmed.strip_prefix("/resume ") {
        let target_id = target_id.trim();
        if !target_id.is_empty() {
            return Some(SlashCommand::Resume(Some(target_id.to_string())));
        }
        return Some(SlashCommand::Resume(None));
    }
    if trimmed == "/copy" {
        return Some(SlashCommand::Copy);
    }
    if trimmed == "/compact" {
        return Some(SlashCommand::Compact);
    }
    if trimmed == "/shell" {
        return Some(SlashCommand::Shell);
    }
    if trimmed == "/permissions" || trimmed == "/perm" {
        return Some(SlashCommand::Permissions(None));
    }
    if let Some(arg) = trimmed
        .strip_prefix("/permissions ")
        .or_else(|| trimmed.strip_prefix("/perm "))
    {
        let arg = arg.trim();
        if !arg.is_empty() {
            return Some(SlashCommand::Permissions(Some(arg.to_string())));
        }
        return Some(SlashCommand::Permissions(None));
    }
    if trimmed == "/reasoning" {
        return Some(SlashCommand::Reasoning(None));
    }
    if let Some(level) = trimmed.strip_prefix("/reasoning ") {
        let level = level.trim();
        if !level.is_empty() {
            return Some(SlashCommand::Reasoning(Some(level.to_string())));
        }
        return Some(SlashCommand::Reasoning(None));
    }
    if let Some(target_id) = trimmed.strip_prefix("/switch ") {
        let target_id = target_id.trim();
        if !target_id.is_empty() {
            return Some(SlashCommand::Switch(target_id.to_string()));
        }
        return Some(SlashCommand::Unknown("usage: /switch <id>".to_string()));
    }
    if trimmed == "/thinking" {
        return Some(SlashCommand::ToggleThinking);
    }
    if trimmed == "/expand" || trimmed == "/show" {
        return Some(SlashCommand::Expand(None));
    }
    if let Some(arg) = trimmed
        .strip_prefix("/expand ")
        .or_else(|| trimmed.strip_prefix("/show "))
    {
        let arg = arg.trim();
        return Some(SlashCommand::Expand(
            (!arg.is_empty()).then(|| arg.to_string()),
        ));
    }
    if trimmed == "/clear" {
        return Some(SlashCommand::Clear);
    }
    if trimmed == "/settings" || trimmed == "/config" {
        return Some(SlashCommand::Settings(SettingsCommand::Menu));
    }
    if let Some(rest) = trimmed
        .strip_prefix("/settings ")
        .or_else(|| trimmed.strip_prefix("/config "))
    {
        return Some(parse_settings_command(rest));
    }
    if let Some(target_id) = trimmed.strip_prefix("/fork ") {
        let target_id = target_id.trim();
        if !target_id.is_empty() {
            return Some(SlashCommand::Fork(target_id.to_string()));
        }
        return Some(SlashCommand::Unknown("usage: /fork <new_id>".to_string()));
    }
    if let Some(del_id) = trimmed.strip_prefix("/delete ") {
        let del_id = del_id.trim();
        if !del_id.is_empty() {
            return Some(SlashCommand::Delete(del_id.to_string()));
        }
        return Some(SlashCommand::Unknown("usage: /delete <id>".to_string()));
    }
    if trimmed == "/model" {
        return Some(SlashCommand::Model(None));
    }
    if let Some(next_model) = trimmed.strip_prefix("/model ") {
        let next_model = next_model.trim();
        if !next_model.is_empty() {
            return Some(SlashCommand::Model(Some(next_model.to_string())));
        }
        return Some(SlashCommand::Model(None));
    }
    if let Some(mode_raw) = trimmed.strip_prefix("/mode ") {
        let mode_raw = mode_raw.trim().to_ascii_lowercase();
        let mode = match mode_raw.as_str() {
            "tui" => UiMode::Tui,
            "cli" | "plain" => UiMode::Cli,
            "auto" => UiMode::Auto,
            _ => {
                return Some(SlashCommand::Unknown(
                    "usage: /mode <tui|cli|auto>".to_string(),
                ));
            }
        };
        return Some(SlashCommand::SwitchMode(mode));
    }
    if let Some(rest) = trimmed.strip_prefix("/image ") {
        let (path, prompt) = parse_image_cmd_args(rest);
        if !path.is_empty() {
            return Some(SlashCommand::Image {
                path: path.to_string(),
                prompt: prompt.to_string(),
            });
        }
        return Some(SlashCommand::Unknown(
            "usage: /image <path> [prompt]".to_string(),
        ));
    }
    Some(SlashCommand::Unknown(trimmed.to_string()))
}

pub fn parse_reasoning_level(raw: &str) -> Result<Option<elfin_ir::ReasoningEffort>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => Ok(None),
        "minimal" => Ok(Some(elfin_ir::ReasoningEffort::Minimal)),
        "low" => Ok(Some(elfin_ir::ReasoningEffort::Low)),
        "medium" | "med" => Ok(Some(elfin_ir::ReasoningEffort::Medium)),
        "high" => Ok(Some(elfin_ir::ReasoningEffort::High)),
        "xhigh" => Ok(Some(elfin_ir::ReasoningEffort::XHigh)),
        other => Err(format!(
            "unknown reasoning level `{other}` (expected off, minimal, low, medium, high, or xhigh)"
        )),
    }
}

fn parse_settings_command(rest: &str) -> SlashCommand {
    let trimmed = rest.trim();
    if trimmed.is_empty() || trimmed == "show" {
        return SlashCommand::Settings(SettingsCommand::Show);
    }
    if matches!(trimmed, "setup" | "edit" | "init") {
        return SlashCommand::Settings(SettingsCommand::Setup);
    }
    if matches!(trimmed, "clear_key" | "clear-key") {
        return SlashCommand::Settings(SettingsCommand::ClearApiKey);
    }
    if let Some((key, val)) = trimmed.split_once(char::is_whitespace) {
        let val = val.trim();
        if !val.is_empty() {
            return match key.to_ascii_lowercase().as_str() {
                "base_url" | "baseurl" | "url" => {
                    SlashCommand::Settings(SettingsCommand::SetBaseUrl(val.to_string()))
                }
                "api_key" | "apikey" | "key" => {
                    SlashCommand::Settings(SettingsCommand::SetApiKey(val.to_string()))
                }
                "model" => SlashCommand::Settings(SettingsCommand::SetModel(val.to_string())),
                "provider" => {
                    SlashCommand::Settings(SettingsCommand::SetProvider(val.to_string()))
                }
                "api" => SlashCommand::Settings(SettingsCommand::SetApi(val.to_string())),
                _ => SlashCommand::Unknown(
                    "usage: /settings [show|setup|base_url <url>|api_key <key>|model <id>|provider <name>|api <wire>|clear_key]"
                        .to_string(),
                ),
            };
        }
    }
    SlashCommand::Unknown(
        "usage: /settings [show|setup|base_url <url>|api_key <key>|model <id>|provider <name>|api <wire>|clear_key]"
            .to_string(),
    )
}

fn parse_image_cmd_args(rest: &str) -> (&str, &str) {
    let trimmed = rest.trim();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_open.find('"') {
            let path = &after_open[..end_quote];
            let prompt = after_open[end_quote + 1..].trim();
            return (
                path,
                if prompt.is_empty() {
                    "Describe this image."
                } else {
                    prompt
                },
            );
        }
    }
    match trimmed.split_once(char::is_whitespace) {
        Some((p, q)) => {
            let q = q.trim();
            (
                p.trim(),
                if q.is_empty() {
                    "Describe this image."
                } else {
                    q
                },
            )
        }
        None => (trimmed, "Describe this image."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_slash_commands_and_quoted_image_paths() {
        assert_eq!(parse_slash_command("hello"), None);
        assert_eq!(parse_slash_command("/help"), Some(SlashCommand::Help));
        assert_eq!(
            parse_slash_command("/model"),
            Some(SlashCommand::Model(None))
        );
        assert_eq!(
            parse_slash_command("/model deepseek-chat"),
            Some(SlashCommand::Model(Some("deepseek-chat".into())))
        );
        assert_eq!(
            parse_slash_command("/resume"),
            Some(SlashCommand::Resume(None))
        );
        assert_eq!(
            parse_slash_command("/resume sess-1"),
            Some(SlashCommand::Resume(Some("sess-1".into())))
        );
        assert_eq!(parse_slash_command("/copy"), Some(SlashCommand::Copy));
        assert_eq!(
            parse_slash_command("!git status"),
            Some(SlashCommand::LocalShell {
                cmd: "git status".into(),
                inject_context: true,
            })
        );
        assert_eq!(
            parse_slash_command("!!git diff"),
            Some(SlashCommand::LocalShell {
                cmd: "git diff".into(),
                inject_context: false,
            })
        );
        assert_eq!(
            parse_slash_command("/mode tui"),
            Some(SlashCommand::SwitchMode(UiMode::Tui))
        );
        assert_eq!(
            parse_slash_command("/settings"),
            Some(SlashCommand::Settings(SettingsCommand::Menu))
        );
        assert_eq!(
            parse_slash_command("/settings show"),
            Some(SlashCommand::Settings(SettingsCommand::Show))
        );
        assert_eq!(
            parse_slash_command("/config setup"),
            Some(SlashCommand::Settings(SettingsCommand::Setup))
        );
        assert_eq!(
            parse_slash_command("/settings base_url https://api.example.com/v1"),
            Some(SlashCommand::Settings(SettingsCommand::SetBaseUrl(
                "https://api.example.com/v1".to_string()
            )))
        );
        assert_eq!(
            parse_slash_command("/settings api_key sk-test-123"),
            Some(SlashCommand::Settings(SettingsCommand::SetApiKey(
                "sk-test-123".to_string()
            )))
        );
        assert_eq!(
            parse_slash_command("/settings model deepseek-flash"),
            Some(SlashCommand::Settings(SettingsCommand::SetModel(
                "deepseek-flash".to_string()
            )))
        );
        assert_eq!(
            parse_slash_command("/settings clear_key"),
            Some(SlashCommand::Settings(SettingsCommand::ClearApiKey))
        );
        assert_eq!(
            parse_slash_command("/image \"my dir/a.png\" inspect this"),
            Some(SlashCommand::Image {
                path: "my dir/a.png".to_string(),
                prompt: "inspect this".to_string()
            })
        );
        assert_eq!(
            parse_slash_command("/image pic.png"),
            Some(SlashCommand::Image {
                path: "pic.png".to_string(),
                prompt: "Describe this image.".to_string()
            })
        );
        assert_eq!(
            parse_slash_command("/switch sess-2"),
            Some(SlashCommand::Switch("sess-2".to_string()))
        );
        assert_eq!(parse_slash_command("/compact"), Some(SlashCommand::Compact));
        assert_eq!(parse_slash_command("/shell"), Some(SlashCommand::Shell));
        assert_eq!(
            parse_slash_command("/reasoning low"),
            Some(SlashCommand::Reasoning(Some("low".to_string())))
        );
        assert_eq!(
            parse_reasoning_level("low").expect("low"),
            Some(elfin_ir::ReasoningEffort::Low)
        );
        assert_eq!(parse_reasoning_level("off").expect("off"), None);
    }
}
