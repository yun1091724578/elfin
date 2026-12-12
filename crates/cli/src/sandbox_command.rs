//! Pure host-command data and argument parsing.
use std::path::PathBuf;
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Diff(Option<String>),
    Apply(String, String),
    Rollback(String, String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct SandboxCommand {
    pub(crate) root: PathBuf,
    pub(crate) operation: Operation,
}
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Group {
    Plan(Vec<String>),
    Apply(String),
    Rollback(String),
    Accept(String),
}
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Operation {
    Create(PathBuf, Vec<String>),
    Status,
    Group(Group),
    Import(PathBuf, Vec<String>),
    Review(Action),
    Fetch(String, String, String),
}

impl SandboxCommand {
    pub(crate) fn parse(args: Vec<String>) -> Result<Self, String> {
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
        Ok(Self {
            root: root.into(),
            operation,
        })
    }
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
            assert!(
                SandboxCommand::parse(input.split_whitespace().map(str::to_owned).collect())
                    .is_ok()
            );
        }
        for input in [
            "--sandbox-apply root a",
            "--sandbox-rollback root",
            "--sandbox-import root project",
            "--sandbox-diff root a b",
            "--sandbox-diff root --json",
        ] {
            assert!(
                SandboxCommand::parse(input.split_whitespace().map(str::to_owned).collect())
                    .is_err()
            );
        }
    }
}
