//! Parse CLI flags into typed sandbox operations and validate Phase 3B egress/broker CLI specs.
use elfin_ir::{SandboxModeKind, SandboxNetworkMode};
pub use elfin_sandbox::command::{Action, SandboxCommand};
use elfin_sandbox::command::{Group, Operation};
pub use elfin_sandbox::{
    normalize_allow_domain, parse_credential_spec, validate_credential_spec, ParsedCredentialSpec,
};
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

/// Validate and canonicalize one `--sandbox-allow-preset <name>` value via `elfin_sandbox`.
pub fn parse_allow_preset(raw: &str) -> Result<String, String> {
    elfin_sandbox::parse_allow_preset(raw).map(|p| p.as_str().to_string())
}

/// Fail-closed validation for Phase 3B proxy/credential CLI flag combinations.
pub(crate) fn validate_proxy_flag_combination(
    has_any_proxy_flags: bool,
    sandbox_allow_network_explicit: bool,
    sandbox_network: &SandboxNetworkMode,
    sandbox_mode: SandboxModeKind,
) -> Result<(), String> {
    if !has_any_proxy_flags {
        return Ok(());
    }
    if sandbox_allow_network_explicit || *sandbox_network == SandboxNetworkMode::HostUnrestricted {
        return Err(
            "--sandbox-allow-network cannot be combined with --sandbox-allow-domain, --sandbox-allow-preset, --sandbox-credential, or --sandbox-allow-advisory-proxy (choose either unrestricted network or loopback egress proxy)".into(),
        );
    }
    if sandbox_mode == SandboxModeKind::Off {
        return Err(
            "--sandbox-allow-domain, --sandbox-allow-preset, --sandbox-credential, and --sandbox-allow-advisory-proxy require the in-place workspace sandbox and cannot be combined with --no-sandbox, --sandbox-mode off, or --no-tools".into(),
        );
    }
    Ok(())
}

/// Parse standalone optional-workspace flag (`--sandbox-enable-loopback [dir]`, `--sandbox-cleanup [dir]`).
pub(crate) fn parse_optional_workspace_flag(
    args: Vec<String>,
    label: &str,
) -> Result<PathBuf, String> {
    match args.as_slice() {
        [_flag] => Ok(PathBuf::from(".")),
        [_flag, dir] => {
            let trimmed = dir.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                return Err(format!(
                    "{label} expects an optional workspace directory (cannot be combined with other flags)"
                ));
            }
            Ok(PathBuf::from(dir))
        }
        _ => Err(format!("{label} accepts at most one workspace directory")),
    }
}

/// Parse standalone `--sandbox-enable-loopback [dir]` arguments into a workspace path.
pub(crate) fn parse_enable_loopback_workspace(args: Vec<String>) -> Result<PathBuf, String> {
    parse_optional_workspace_flag(args, "--sandbox-enable-loopback")
}

/// Action returned by the grouped `elfin sandbox <subcommand>` parser.
pub(crate) enum GroupedSandboxAction {
    Help(String),
    Init(String),
    EnableLoopback(PathBuf),
    CleanupAcls(PathBuf),
    Command(SandboxCommand),
}

pub(crate) fn is_grouped_subcommand_name(arg: &str) -> bool {
    matches!(
        arg,
        "cleanup"
            | "enable-loopback"
            | "init"
            | "create"
            | "status"
            | "plan"
            | "diff"
            | "apply"
            | "accept"
            | "rollback"
            | "import"
            | "fetch"
            | "help"
            | "--help"
            | "-h"
    )
}

/// Focused help text for `elfin sandbox <subcommand>`.
pub fn sandbox_help_text() -> String {
    concat!(
        "elfin sandbox — OS sandbox maintenance and offline snapshot commands\n\n",
        "USAGE:\n",
        "  elfin sandbox <SUBCOMMAND> [ARGS...]\n\n",
        "IN-PLACE WORKSPACE SANDBOX MAINTENANCE:\n",
        "  cleanup [DIR]                         Remove leftover Windows AppContainer ACLs for [DIR] (default: '.')\n",
        "  enable-loopback [DIR]                 Register Windows AppContainer loopback exemption for [DIR] (default: '.')\n\n",
        "OFFLINE SNAPSHOT WORKSPACE COMMANDS:\n",
        "  init <NEW_DIR>                        Create a dedicated offline workspace and install the tools worker\n",
        "  create <DIR> <PROJECT> <FILE...>      Provision an offline workspace and import selected files\n",
        "  status <DIR>                          Inspect worker, pending changes, conflicts and recovery token\n",
        "  plan <DIR> [FILE...]                  Review selected changes (default all changed tracked files)\n",
        "  diff <DIR> [FILE]                     List tracked changes or show the replacement hunk and token\n",
        "  apply <DIR> [FILE] <TOKEN>            Apply a reviewed batch (or single FILE) after rechecking\n",
        "  accept <DIR> <TOKEN>                  Keep an applied batch as the new baseline, ending rollback\n",
        "  rollback <DIR> [FILE] <TOKEN>         Undo a batch / recover publication (or restore single FILE baseline)\n",
        "  import <DIR> <PROJECT> <FILE...>      Snapshot explicit relative paths, using / separators\n",
        "  fetch <DIR> <HTTPS_URL> <SHA256> <FILE> Import one pinned artifact, never overwrite\n",
    )
    .to_string()
}

/// Parse grouped `elfin sandbox <subcommand> [args...]` without duplicating legacy flag validation.
pub(crate) fn parse_grouped_subcommand(args: Vec<String>) -> Result<GroupedSandboxAction, String> {
    let [_group, rest @ ..] = args.as_slice() else {
        return Ok(GroupedSandboxAction::Help(sandbox_help_text()));
    };
    let Some((sub, tail)) = rest.split_first() else {
        return Ok(GroupedSandboxAction::Help(sandbox_help_text()));
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => Ok(GroupedSandboxAction::Help(sandbox_help_text())),
        "cleanup" => {
            let mut forwarded = Vec::with_capacity(1 + tail.len());
            forwarded.push("elfin sandbox cleanup".to_string());
            forwarded.extend(tail.iter().cloned());
            parse_optional_workspace_flag(forwarded, "elfin sandbox cleanup")
                .map(GroupedSandboxAction::CleanupAcls)
        }
        "enable-loopback" => {
            let mut forwarded = Vec::with_capacity(1 + tail.len());
            forwarded.push("elfin sandbox enable-loopback".to_string());
            forwarded.extend(tail.iter().cloned());
            parse_optional_workspace_flag(forwarded, "elfin sandbox enable-loopback")
                .map(GroupedSandboxAction::EnableLoopback)
        }
        "init" => match tail {
            [root] if !root.trim().is_empty() && !root.starts_with('-') => {
                Ok(GroupedSandboxAction::Init(root.clone()))
            }
            _ => Err("elfin sandbox init requires exactly one new directory".into()),
        },
        "create" | "status" | "plan" | "diff" | "apply" | "accept" | "rollback" | "import"
        | "fetch" => {
            let mut forwarded = Vec::with_capacity(1 + tail.len());
            forwarded.push(format!("--sandbox-{sub}"));
            forwarded.extend(tail.iter().cloned());
            parse(forwarded).map(GroupedSandboxAction::Command)
        }
        other => Err(format!(
            "unknown sandbox subcommand `{other}` (run `elfin sandbox --help`)"
        )),
    }
}

/// Parse standalone `--internal-proxy-bridge <unix-socket> -- <program> [args...]` from OS args.
pub(crate) fn parse_internal_proxy_bridge_parts<I>(
    iter: I,
) -> Result<(PathBuf, OsString, Vec<OsString>), String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = iter.into_iter();
    let _flag = it.next();
    let Some(sock) = it.next() else {
        return Err("--internal-proxy-bridge requires <unix-socket> -- <program> [args...]".into());
    };
    if sock.is_empty() || sock == OsStr::new("--") {
        return Err("--internal-proxy-bridge requires a non-empty <unix-socket> path".into());
    }
    let Some(sep) = it.next() else {
        return Err("--internal-proxy-bridge requires `-- <program> [args...]`".into());
    };
    if sep != OsStr::new("--") {
        return Err("--internal-proxy-bridge expects `--` separator after <unix-socket>".into());
    }
    let Some(program) = it.next() else {
        return Err("--internal-proxy-bridge requires <program> after `--`".into());
    };
    if program.is_empty() {
        return Err("--internal-proxy-bridge <program> must not be empty".into());
    }
    let args: Vec<OsString> = it.collect();
    Ok((PathBuf::from(sock), program, args))
}

fn is_terminal_unsafe_json_unicode(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x007F..=0x009F     // DEL + C1 control characters (8-bit CSI/OSC/DCS)
            | 0x061C        // Arabic Letter Mark
            | 0x200E..=0x200F // LRM, RLM
            | 0x202A..=0x202E // Bidi embeddings & overrides (Trojan Source)
            | 0x2066..=0x2069 // Bidi isolates
            | 0xE0000..=0xE007F // Unicode Tag characters
    )
}

/// Escape Unicode Bidi/Tag and C1 control characters inside serialized JSON strings using valid
/// JSON `\uXXXX` (and UTF-16 surrogate pair) escapes so terminal output (`--sandbox-diff`) stays
/// both 100% lossless JSON and immune to Trojan-Source/escape terminal injection.
fn escape_terminal_unsafe_json_unicode(json: &str) -> String {
    if !json.chars().any(is_terminal_unsafe_json_unicode) {
        return json.to_string();
    }
    let mut out = String::with_capacity(json.len() + 16);
    for ch in json.chars() {
        if is_terminal_unsafe_json_unicode(ch) {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{unit:04x}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strip Windows verbatim `\\?\` prefixes on display path fields (`project`, `workspace`) in
/// sandbox admin JSON output (e.g., `--sandbox-status`).
fn normalize_display_paths(value: &serde_json::Value) -> Cow<'_, serde_json::Value> {
    let Some(obj) = value.as_object() else {
        return Cow::Borrowed(value);
    };
    let has_verbatim = ["project", "workspace"].iter().any(|key| {
        obj.get(*key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| s.starts_with(r"\\?\"))
    });
    if !has_verbatim {
        return Cow::Borrowed(value);
    }
    let mut cloned = obj.clone();
    for key in ["project", "workspace"] {
        if let Some(s) = cloned.get(key).and_then(serde_json::Value::as_str) {
            if s.starts_with(r"\\?\") {
                cloned.insert(
                    key.to_string(),
                    serde_json::Value::String(elfin_fs::strip_verbatim_prefix_str(s)),
                );
            }
        }
    }
    Cow::Owned(serde_json::Value::Object(cloned))
}

pub fn format_output(value: &serde_json::Value, pretty: bool) -> String {
    let normalized = normalize_display_paths(value);
    let target = normalized.as_ref();
    if pretty {
        let raw = serde_json::to_string_pretty(target).unwrap_or_else(|_| target.to_string());
        escape_terminal_unsafe_json_unicode(&raw)
    } else {
        target.to_string()
    }
}

pub(crate) fn is_subcommand(flag: &str) -> bool {
    matches!(
        flag,
        "--sandbox-create"
            | "--sandbox-status"
            | "--sandbox-plan"
            | "--sandbox-apply"
            | "--sandbox-rollback"
            | "--sandbox-accept"
            | "--sandbox-import"
            | "--sandbox-diff"
            | "--sandbox-fetch"
    )
}

pub(crate) fn parse(args: Vec<String>) -> Result<SandboxCommand, String> {
    if args
        .iter()
        .skip(1)
        .any(|v| v.trim().is_empty() || v.starts_with("--"))
    {
        return Err("empty sandbox argument or unexpected flag".into());
    }
    let [flag, root, rest @ ..] = args.as_slice() else {
        return Err("missing sandbox directory".into());
    };
    let valid_token = |t: &str| t.len() == 64 && t.bytes().all(|c| c.is_ascii_hexdigit());
    let operation = match (flag.as_str(), rest) {
        ("--sandbox-create", [source, files @ ..]) if !files.is_empty() => {
            Operation::Create(source.into(), files.to_vec())
        }
        ("--sandbox-status", []) => Operation::Status,
        ("--sandbox-plan", files) => Operation::Group(Group::Plan(files.to_vec())),
        ("--sandbox-apply", [token]) if valid_token(token) => {
            Operation::Group(Group::Apply(token.clone()))
        }
        ("--sandbox-rollback", [token]) if valid_token(token) => {
            Operation::Group(Group::Rollback(token.clone()))
        }
        ("--sandbox-accept", [token]) if valid_token(token) => {
            Operation::Group(Group::Accept(token.clone()))
        }
        ("--sandbox-import", [source, files @ ..]) if !files.is_empty() => {
            Operation::Import(source.into(), files.to_vec())
        }
        ("--sandbox-diff", []) => Operation::Review(Action::Diff(None)),
        ("--sandbox-diff", [name]) => Operation::Review(Action::Diff(Some(name.clone()))),
        ("--sandbox-apply", [name, token]) => {
            Operation::Review(Action::Apply(name.clone(), token.clone()))
        }
        ("--sandbox-rollback", [name, token]) => {
            Operation::Review(Action::Rollback(name.clone(), token.clone()))
        }
        ("--sandbox-fetch", [url, hash, name]) => {
            Operation::Fetch(url.clone(), hash.clone(), name.clone())
        }
        _ => return Err("invalid sandbox command, see --help".into()),
    };
    Ok(SandboxCommand {
        root: root.into(),
        operation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_sandbox::CredentialPreset;

    #[test]
    fn mutation_requires_an_explicit_file_and_review_token() {
        for input in [
            "--sandbox-import root project a",
            "--sandbox-diff root",
            "--sandbox-apply root a token",
            "--sandbox-rollback root a token",
            "--sandbox-fetch root url hash a",
        ] {
            assert!(parse(input.split_whitespace().map(str::to_owned).collect()).is_ok());
        }
        for input in [
            "--sandbox-apply root a",
            "--sandbox-rollback root",
            "--sandbox-import root project",
            "--sandbox-diff root a b",
            "--sandbox-diff root --json",
        ] {
            assert!(parse(input.split_whitespace().map(str::to_owned).collect()).is_err());
        }
    }

    #[test]
    fn format_output_pretty_prints_sanitizes_and_strips_windows_verbatim_prefix() {
        let val = serde_json::json!({"revision": 0, "token": "abc"});
        let compact = format_output(&val, false);
        assert!(!compact.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&compact).unwrap(),
            val
        );

        let pretty = format_output(&val, true);
        assert!(pretty.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&pretty).unwrap(),
            val
        );

        let status = serde_json::json!({
            "snapshot": "ready",
            "project": r"\\?\C:\Users\alice\repo",
            "workspace": r"\\?\UNC\server\share\box\work",
        });
        for pretty_mode in [false, true] {
            let rendered = format_output(&status, pretty_mode);
            let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
            assert_eq!(parsed["project"], r"C:\Users\alice\repo");
            assert_eq!(parsed["workspace"], r"\\server\share\box\work");
        }

        let dirty = serde_json::json!({
            "diff": "safe\u{202E}trojan\u{2066}iso\u{2069}\u{E0041}\u{009B}2J"
        });
        let safe_tty = format_output(&dirty, true);
        assert!(
            !safe_tty.contains('\u{202E}')
                && !safe_tty.contains('\u{2066}')
                && !safe_tty.contains('\u{2069}')
                && !safe_tty.contains('\u{E0041}')
                && !safe_tty.contains('\u{009B}'),
            "pretty terminal output must escape Bidi/Tag/C1 chars: {safe_tty:?}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&safe_tty).unwrap(),
            dirty
        );
    }

    #[test]
    fn phase3b_proxy_and_loopback_flags_are_not_hijacked_as_offline_subcommands() {
        for flag in [
            "--sandbox-allow-domain",
            "--sandbox-allow-preset",
            "--sandbox-credential",
            "--sandbox-allow-advisory-proxy",
            "--sandbox-enable-loopback",
            "--internal-proxy-bridge",
        ] {
            assert!(
                !is_subcommand(flag),
                "`{flag}` must not be hijacked by sandbox_command::is_subcommand"
            );
        }
    }

    #[test]
    fn delegated_domain_preset_and_credential_parsers_work_via_elfin_sandbox() {
        assert_eq!(normalize_allow_domain("*.npmjs.org").unwrap(), "npmjs.org");
        assert!(normalize_allow_domain("localhost").is_err());
        assert_eq!(parse_allow_preset("cargo").unwrap(), "rust");
        assert!(parse_allow_preset("unknown").is_err());
        assert_eq!(
            parse_credential_spec("github@GITHUB_TOKEN").unwrap(),
            ParsedCredentialSpec::Preset {
                preset: CredentialPreset::Github,
                env_var: "GITHUB_TOKEN".to_string(),
            }
        );
        assert!(validate_credential_spec("custom=https://api.example.com@MY_TOKEN").is_ok());
        assert!(validate_credential_spec("custom=http://api.example.com@TOK").is_err());
    }
}
