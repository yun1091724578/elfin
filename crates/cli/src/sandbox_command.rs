//! Parse CLI flags into typed sandbox operations.
pub use elfin_sandbox::command::{Action, SandboxCommand};
use elfin_sandbox::command::{Group, Operation};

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

pub fn format_output(value: &serde_json::Value, pretty: bool) -> String {
    if pretty {
        let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
        escape_terminal_unsafe_json_unicode(&raw)
    } else {
        value.to_string()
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
    fn format_output_pretty_prints_on_tty_and_stays_compact_for_pipes() {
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

        // Terminal output (`pretty = true`) escapes Bidi overrides, Unicode Tags, and C1 controls
        // as valid JSON `\uXXXX` escapes while remaining lossless JSON.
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
}
