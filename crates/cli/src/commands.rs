use crate::config::UiMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsField {
    Profile,
    Provider,
    Model,
    Api,
    BaseUrl,
    ApiKey,
    PermissionMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsCommand {
    Menu,
    Show,
    Setup,
    EditField(SettingsField),
    UseProfile(String),
    SetBaseUrl(String),
    SetApiKey(String),
    SetModel(String),
    SetProvider(String),
    SetApi(String),
    SetPermissionMode(String),
    ClearApiKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashCommand {
    Help,
    HelpAll,
    Stats,
    Diff(Option<usize>),
    Undo,
    Exit,
    New(Option<String>),
    Sessions,
    Resume(Option<String>),
    Switch(Option<String>),
    Fork(Option<String>),
    Delete(String),
    Compact,
    Shell,
    Web(Option<String>),
    Hooks(Option<String>),
    Skills(Option<String>),
    Skill { name: String, prompt: String },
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

// Completion and help share command spelling, arguments and descriptions.
macro_rules! slash_commands {
    ($(($completion:literal, $usage:literal, $description:literal)),+ $(,)?) => {
        pub const SLASH_COMMAND_CATALOG: &[(&str, &str)] = &[$(($completion, $description)),+];
        pub fn help_text() -> String {
            use std::fmt::Write;
            let mut help = String::from("Slash commands:\n");
            $(let _ = writeln!(help, "  {:<32}{}", $usage, $description);)+
            help.push_str("  !<cmd>                          Run local shell command & attach output to next turn\n");
            help.push_str("  !!<cmd>                         Run local shell command (local output only)");
            help
        }
    };
}

slash_commands! {
    ("/help", "/help [all]", "Getting started and shortcuts"),
    ("/settings setup", "/settings setup", "Connect a model provider"),
    ("/model", "/model [id|profile]", "Choose a model or profile"),
    ("/permissions", "/permissions [tier|mode|save|rules|clear]", "Review access and approval rules"),
    ("/resume", "/resume [id]", "Continue a saved session"),
    ("/new", "/new [name]", "Start a fresh session"),
    ("/diff", "/diff [number]", "Inspect the latest editing task and its distance in turns"),
    ("/undo", "/undo", "Draft an undo request for the latest confirmed edits"),
    ("/settings", "/settings", "Interactive settings menu"),
    ("/settings show", "/settings show", "Print current settings"),
    ("/settings profile", "/settings profile [name]", "Manage or switch saved model profiles"),
    ("/settings base_url ", "/settings base_url [url]", "Set and persist base_url"),
    ("/settings api_key ", "/settings api_key [key]", "Set and persist api_key (or ${ENV_VAR})"),
    ("/settings model ", "/settings model [id]", "Pick or set default model"),
    ("/settings provider ", "/settings provider [name]", "Pick or set provider (deepseek|openai|anthropic|openrouter|moonshot)"),
    ("/settings api ", "/settings api [wire]", "Pick or set wire api (openai-completions|openai-responses|anthropic-messages)"),
    ("/settings permission_mode ", "/settings permission_mode [mode]", "Pick or set default permission mode (auto|accept-edits|bypass)"),
    ("/settings clear_key", "/settings clear_key", "Clear saved api_key"),
    ("/stats", "/stats", "Session and last turn metrics"),
    ("/copy", "/copy", "Copy last assistant reply to clipboard"),
    ("/expand", "/expand [id|all]", "Open clickable thinking/tool inspector (or Ctrl+O) or print item"),
    ("/thinking", "/thinking", "Toggle inline thinking expansion (collapsed by default)"),
    ("/mode ", "/mode <tui|cli|auto>", "Switch UI mode"),
    ("/clear", "/clear", "Clear screen only (use /new for a fresh session)"),
    ("/image ", "/image <path> [text]", "Attach a local image with optional prompt"),
    ("/sessions", "/sessions", "Browse and switch saved sessions"),
    ("/switch", "/switch [id]", "Switch sessions"),
    ("/fork", "/fork [new_id]", "Fork current session (auto-named if omitted)"),
    ("/delete ", "/delete <id>", "Delete a session"),
    ("/compact", "/compact", "Compact current session history"),
    ("/shell", "/shell", "Toggle workspace shell tool"),
    ("/web", "/web [status|on|off|search|fetch]", "Inspect web status or toggle web search/fetch"),
    ("/hooks", "/hooks [status|trust|revoke]", "Inspect loaded hooks or trust/revoke project .elfin/hooks.json"),
    ("/skills", "/skills [status|reload|trust|revoke|search <q>]", "Inspect skills, reload, search, or trust/revoke project skills"),
    ("/skill ", "/skill <name> [prompt]", "Invoke a specific skill explicitly for this turn"),
    ("/reasoning ", "/reasoning [default|off|minimal|low|med|high|xhigh|max]", "Inspect or set reasoning effort"),
    ("/exit", "/exit, /quit", "Exit elfin"),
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
    if trimmed == "/diff" {
        return Some(SlashCommand::Diff(None));
    }
    if let Some(index) = trimmed.strip_prefix("/diff ") {
        return Some(match index.trim().parse::<usize>() {
            Ok(i) if i > 0 => SlashCommand::Diff(Some(i)),
            _ => SlashCommand::Unknown(trimmed.to_owned()),
        });
    }
    if trimmed == "/undo" {
        return Some(SlashCommand::Undo);
    }
    if trimmed == "/stats" {
        return Some(SlashCommand::Stats);
    }
    if trimmed == "/help all" {
        return Some(SlashCommand::HelpAll);
    }
    if trimmed == "/help" || trimmed == "/?" {
        return Some(SlashCommand::Help);
    }
    if trimmed == "/exit" || trimmed == "/quit" {
        return Some(SlashCommand::Exit);
    }
    if trimmed == "/new" {
        return Some(SlashCommand::New(None));
    }
    if let Some(name) = trimmed.strip_prefix("/new ") {
        let name = name.trim();
        return Some(SlashCommand::New(
            (!name.is_empty()).then(|| name.to_string()),
        ));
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
    if trimmed == "/web" {
        return Some(SlashCommand::Web(None));
    }
    if let Some(arg) = trimmed.strip_prefix("/web ") {
        let arg = arg.trim();
        return Some(SlashCommand::Web(
            (!arg.is_empty()).then(|| arg.to_ascii_lowercase()),
        ));
    }
    if trimmed == "/hooks" {
        return Some(SlashCommand::Hooks(None));
    }
    if let Some(arg) = trimmed.strip_prefix("/hooks ") {
        let arg = arg.trim();
        return Some(SlashCommand::Hooks(
            (!arg.is_empty()).then(|| arg.to_ascii_lowercase()),
        ));
    }
    if trimmed == "/skills" {
        return Some(SlashCommand::Skills(None));
    }
    if let Some(arg) = trimmed.strip_prefix("/skills ") {
        let arg = arg.trim();
        return Some(SlashCommand::Skills(
            (!arg.is_empty()).then(|| arg.to_string()),
        ));
    }
    if trimmed == "/skill" {
        return Some(SlashCommand::Unknown(
            "usage: /skill <name> [prompt]".to_string(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("/skill ") {
        let rest = rest.trim();
        if rest.is_empty() {
            return Some(SlashCommand::Unknown(
                "usage: /skill <name> [prompt]".to_string(),
            ));
        }
        let (name, prompt) = match rest.find(char::is_whitespace) {
            Some(idx) => (&rest[..idx], rest[idx..].trim()),
            None => (rest, ""),
        };
        return Some(SlashCommand::Skill {
            name: name.to_string(),
            prompt: prompt.to_string(),
        });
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
    if trimmed == "/switch" {
        return Some(SlashCommand::Switch(None));
    }
    if let Some(target_id) = trimmed.strip_prefix("/switch ") {
        let target_id = target_id.trim();
        return Some(SlashCommand::Switch(
            (!target_id.is_empty()).then(|| target_id.to_string()),
        ));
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
    if trimmed == "/fork" {
        return Some(SlashCommand::Fork(None));
    }
    if let Some(target_id) = trimmed.strip_prefix("/fork ") {
        let target_id = target_id.trim();
        return Some(SlashCommand::Fork(
            (!target_id.is_empty()).then(|| target_id.to_string()),
        ));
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
    if let Some(rest) = trimmed
        .strip_prefix("/image")
        .filter(|s| s.is_empty() || s.starts_with(char::is_whitespace))
    {
        return Some(match parse_image_cmd_args(rest) {
            Ok((path, prompt)) => SlashCommand::Image {
                path: path.into(),
                prompt: prompt.into(),
            },
            Err(msg) => SlashCommand::Unknown(msg),
        });
    }
    Some(SlashCommand::Unknown(trimmed.to_string()))
}

pub fn parse_reasoning_level(raw: &str) -> Result<Option<elfin_ir::ReasoningSetting>, String> {
    elfin_ir::ReasoningSetting::parse_cli(raw)
}

const SETTINGS_USAGE: &str = "usage: /settings [show|setup|profile [name]|provider [name]|model [id]|api [wire]|base_url [url]|api_key [key]|permission_mode [mode]|clear_key]";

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
                "profile" | "profiles" => {
                    SlashCommand::Settings(SettingsCommand::UseProfile(val.to_string()))
                }
                "base_url" | "baseurl" | "url" => {
                    SlashCommand::Settings(SettingsCommand::SetBaseUrl(val.to_string()))
                }
                "api_key" | "apikey" | "key" => {
                    SlashCommand::Settings(SettingsCommand::SetApiKey(val.to_string()))
                }
                "model" => SlashCommand::Settings(SettingsCommand::SetModel(val.to_string())),
                "provider" => SlashCommand::Settings(SettingsCommand::SetProvider(val.to_string())),
                "api" => SlashCommand::Settings(SettingsCommand::SetApi(val.to_string())),
                "perm" | "permission" | "permission_mode" | "permission-mode" | "permissions" => {
                    SlashCommand::Settings(SettingsCommand::SetPermissionMode(val.to_string()))
                }
                _ => SlashCommand::Unknown(SETTINGS_USAGE.to_string()),
            };
        }
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "profile" | "profiles" => {
            SlashCommand::Settings(SettingsCommand::EditField(SettingsField::Profile))
        }
        "provider" => SlashCommand::Settings(SettingsCommand::EditField(SettingsField::Provider)),
        "model" => SlashCommand::Settings(SettingsCommand::EditField(SettingsField::Model)),
        "api" => SlashCommand::Settings(SettingsCommand::EditField(SettingsField::Api)),
        "base_url" | "baseurl" | "url" => {
            SlashCommand::Settings(SettingsCommand::EditField(SettingsField::BaseUrl))
        }
        "api_key" | "apikey" | "key" => {
            SlashCommand::Settings(SettingsCommand::EditField(SettingsField::ApiKey))
        }
        "perm" | "permission" | "permission_mode" | "permission-mode" | "permissions" => {
            SlashCommand::Settings(SettingsCommand::EditField(SettingsField::PermissionMode))
        }
        _ => SlashCommand::Unknown(SETTINGS_USAGE.to_string()),
    }
}

fn parse_image_cmd_args(rest: &str) -> Result<(&str, &str), String> {
    let raw = rest.trim();
    let quoted = raw
        .strip_prefix("& ")
        .map(str::trim_start)
        .filter(|s| s.starts_with(['\'', '"']))
        .unwrap_or(raw);
    let (path, prompt) = if let Some(quote @ ('\'' | '"')) = quoted.chars().next() {
        let (path, rest) = quoted[1..]
            .split_once(quote)
            .ok_or("unclosed quote in /image path")?;
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return Err("expected whitespace after /image path".into());
        }
        (path.trim(), rest.trim())
    } else {
        raw.split_once(char::is_whitespace).unwrap_or((raw, ""))
    };
    if path.is_empty() {
        return Err("empty /image path".into());
    }
    let prompt = prompt.trim();
    Ok((
        path,
        if prompt.is_empty() {
            "Describe this image."
        } else {
            prompt
        },
    ))
}

#[test]
fn image_quotes_are_paired_and_never_run_shell_syntax() {
    assert_eq!(
        parse_image_cmd_args(r"& 'C:\a b.png'  inspect").unwrap(),
        (r"C:\a b.png", "inspect")
    );
    assert_eq!(
        parse_image_cmd_args("& file.png").unwrap(),
        ("&", "file.png")
    );
    for arg in ["", "''", " \" \"", "'bad", "\"bad'", "'ok'extra"] {
        assert!(matches!(
            parse_slash_command(&format!("/image {arg}")),
            Some(SlashCommand::Unknown(_))
        ));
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
            parse_slash_command("/settings model"),
            Some(SlashCommand::Settings(SettingsCommand::EditField(
                SettingsField::Model
            )))
        );
        assert_eq!(
            parse_slash_command("/settings profile"),
            Some(SlashCommand::Settings(SettingsCommand::EditField(
                SettingsField::Profile
            )))
        );
        assert_eq!(
            parse_slash_command("/settings profile relay"),
            Some(SlashCommand::Settings(SettingsCommand::UseProfile(
                "relay".to_string()
            )))
        );
        assert_eq!(
            parse_slash_command("/settings perm bypass"),
            Some(SlashCommand::Settings(SettingsCommand::SetPermissionMode(
                "bypass".to_string()
            )))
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
        assert_eq!(parse_slash_command("/new"), Some(SlashCommand::New(None)));
        assert_eq!(
            parse_slash_command("/new fix-auth"),
            Some(SlashCommand::New(Some("fix-auth".to_string())))
        );
        assert_eq!(
            parse_slash_command("/switch"),
            Some(SlashCommand::Switch(None))
        );
        assert_eq!(
            parse_slash_command("/switch sess-2"),
            Some(SlashCommand::Switch(Some("sess-2".to_string())))
        );
        assert_eq!(parse_slash_command("/fork"), Some(SlashCommand::Fork(None)));
        assert_eq!(
            parse_slash_command("/fork exp-1"),
            Some(SlashCommand::Fork(Some("exp-1".to_string())))
        );
        assert_eq!(parse_slash_command("/compact"), Some(SlashCommand::Compact));
        assert_eq!(parse_slash_command("/shell"), Some(SlashCommand::Shell));
        assert_eq!(
            parse_slash_command("/hooks"),
            Some(SlashCommand::Hooks(None))
        );
        assert_eq!(
            parse_slash_command("/hooks trust"),
            Some(SlashCommand::Hooks(Some("trust".to_string())))
        );
        assert_eq!(
            parse_slash_command("/hooks REVOKE"),
            Some(SlashCommand::Hooks(Some("revoke".to_string())))
        );
        assert_eq!(
            parse_slash_command("/reasoning low"),
            Some(SlashCommand::Reasoning(Some("low".to_string())))
        );
        assert_eq!(
            parse_reasoning_level("low").expect("low"),
            Some(elfin_ir::ReasoningSetting::Low)
        );
        assert_eq!(
            parse_reasoning_level("max").expect("max"),
            Some(elfin_ir::ReasoningSetting::Max)
        );
        assert_eq!(
            parse_reasoning_level("off").expect("off"),
            Some(elfin_ir::ReasoningSetting::Off)
        );
        assert_eq!(parse_reasoning_level("default").expect("default"), None);
    }
}
