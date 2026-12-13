//! Parse CLI flags into typed sandbox operations.
pub use elfin_sandbox::command::{Action, SandboxCommand};
use elfin_sandbox::command::{Group, Operation};

pub fn format_output(value: &serde_json::Value, pretty: bool) -> String {
    if pretty {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    } else {
        value.to_string()
    }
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
    }
}
