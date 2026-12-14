//! Verified L0 inert-probe shell command classification — strictly direct `argv` ONLY with
//! a lean data-driven allowlist of genuinely inert, non-config-reading probes.
//!
//! Security boundary:
//! - String shell commands (`cmd /D /S /C`, `pwsh -Command`, `sh -c`) NEVER qualify for L0.
//! - File/search commands (`cat`, `ls`, `rg`, `grep`, `find`, `head`, `tail`, `wc`, `sort`,
//!   `tree`, `file`, `stat`, `du`, `cut`, `uniq`, `tr`, etc.) are NOT L0 shell commands — agents
//!   must use built-in sandboxed `read_file`/`list_dir`/`search_files` tools instead.
//! - Repo-config-executing commands (`cargo metadata`/`tree`/`fmt` reading `.cargo/config.toml`;
//!   `git status`/`diff`/`log`/`show`/`blame`/`grep` reading `.git/config`) are excluded from L0
//!   and escalate to L1 classifier / interactive approval.
//! - `env` overrides, `baseline_commit`/`compare_commit`/`delivery_base` git-clone modes,
//!   `.bat`/`.cmd` shims, sensitive `cwd`, and symlink-escaping `cwd` are rejected fail-closed.

use super::path::{
    canonical_stays_in_workspace, match_sensitive_path_with_workspace, normalize_path_for_match,
};
use super::shell::match_sensitive_arg_token;
use super::shell_lex::extract_shell_argv;
use serde_json::Value;

enum ProbeRule {
    /// Zero arguments allowed (e.g. `true`, `false`, `whoami`).
    NoArgs,
    /// Exact allowed `argv` sequences (e.g. `["--version"]`, `["rev-parse", "--is-inside-work-tree"]`).
    ExactArgv(&'static [&'static [&'static str]]),
    /// Every argument must satisfy a strict positive flag predicate.
    FlagPredicate(fn(&str) -> bool),
    /// Literal non-sensitive data arguments (e.g. `echo`).
    InertArgs,
}

struct InertProbeEntry {
    binary: &'static str,
    rule: ProbeRule,
}

fn short_cluster_allowed(tok: &str, allowed: &[char]) -> bool {
    tok.starts_with('-')
        && !tok.starts_with("--")
        && tok.len() > 1
        && tok[1..].chars().all(|c| allowed.contains(&c))
}

fn is_pwd_flag(arg: &str) -> bool {
    matches!(arg, "-L" | "-P")
}

fn is_uname_flag(arg: &str) -> bool {
    short_cluster_allowed(arg, &['a', 's', 'n', 'r', 'v', 'm', 'p', 'i', 'o'])
        || matches!(
            arg,
            "--all" | "--kernel-name" | "--machine" | "--operating-system"
        )
}

fn is_date_flag(arg: &str) -> bool {
    matches!(arg, "-u" | "--utc" | "--universal" | "--iso-8601")
        || arg.starts_with("--iso-8601=")
        || arg.starts_with("--rfc-3339=")
        || arg.starts_with('+')
}

const INERT_PROBES: &[InertProbeEntry] = &[
    InertProbeEntry {
        binary: "true",
        rule: ProbeRule::NoArgs,
    },
    InertProbeEntry {
        binary: "false",
        rule: ProbeRule::NoArgs,
    },
    InertProbeEntry {
        binary: "whoami",
        rule: ProbeRule::NoArgs,
    },
    InertProbeEntry {
        binary: "pwd",
        rule: ProbeRule::FlagPredicate(is_pwd_flag),
    },
    InertProbeEntry {
        binary: "uname",
        rule: ProbeRule::FlagPredicate(is_uname_flag),
    },
    InertProbeEntry {
        binary: "date",
        rule: ProbeRule::FlagPredicate(is_date_flag),
    },
    InertProbeEntry {
        binary: "echo",
        rule: ProbeRule::InertArgs,
    },
    InertProbeEntry {
        binary: "git",
        rule: ProbeRule::ExactArgv(&[
            &["--version"],
            &["-v"],
            &["version"],
            &["rev-parse", "--is-inside-work-tree"],
        ]),
    },
    InertProbeEntry {
        binary: "rustc",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-V"]]),
    },
    InertProbeEntry {
        binary: "rustup",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-V"]]),
    },
    InertProbeEntry {
        binary: "cargo",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-V"], &["version"]]),
    },
    InertProbeEntry {
        binary: "python",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-V"]]),
    },
    InertProbeEntry {
        binary: "python3",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-V"]]),
    },
    InertProbeEntry {
        binary: "node",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-v"]]),
    },
    InertProbeEntry {
        binary: "npm",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-v"]]),
    },
    InertProbeEntry {
        binary: "pnpm",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-v"]]),
    },
    InertProbeEntry {
        binary: "yarn",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-v"]]),
    },
    InertProbeEntry {
        binary: "go",
        rule: ProbeRule::ExactArgv(&[&["version"]]),
    },
    InertProbeEntry {
        binary: "dotnet",
        rule: ProbeRule::ExactArgv(&[&["--version"]]),
    },
    InertProbeEntry {
        binary: "java",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-version"]]),
    },
    InertProbeEntry {
        binary: "javac",
        rule: ProbeRule::ExactArgv(&[&["--version"], &["-version"]]),
    },
    InertProbeEntry {
        binary: "gcc",
        rule: ProbeRule::ExactArgv(&[&["--version"]]),
    },
    InertProbeEntry {
        binary: "clang",
        rule: ProbeRule::ExactArgv(&[&["--version"]]),
    },
    InertProbeEntry {
        binary: "make",
        rule: ProbeRule::ExactArgv(&[&["--version"]]),
    },
    InertProbeEntry {
        binary: "cmake",
        rule: ProbeRule::ExactArgv(&[&["--version"]]),
    },
];

fn is_safe_workspace_relative_cwd(raw: &str) -> bool {
    let tok = raw.trim_matches(['"', '\'']);
    if tok.is_empty() {
        return true;
    }
    if tok.starts_with(['/', '\\', '~']) {
        return false;
    }
    if tok.len() >= 2 && tok.as_bytes()[0].is_ascii_alphabetic() && tok.as_bytes()[1] == b':' {
        return false;
    }
    if tok.contains(['$', '%', '*', '?', '[']) {
        return false;
    }
    !tok.split(['/', '\\']).any(|seg| seg == "..")
}

/// Returns `true` if a `shell` invocation is a direct `argv` execution (no OS shell interpreter)
/// of a strictly inert, non-config-reading probe safe to auto-allow at L0 (0ms, 0 tokens).
pub fn is_safe_readonly_shell_command(arguments: &Value, extra_deny_paths: &[String]) -> bool {
    is_safe_readonly_shell_command_with_workspace(arguments, extra_deny_paths, None)
}

/// Returns the lowercase stem of `cmd` ONLY if `cmd` is a bare executable name
/// (`^[A-Za-z0-9_-]+(\.exe)?$` — no `/`, `\`, `:`, `..`, or leading `.`).
fn bare_inert_probe_name(cmd: &str) -> Option<String> {
    let lower = cmd.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(stem.to_string())
}

/// Workspace-aware variant of [`is_safe_readonly_shell_command`] that also verifies `cwd` stays
/// inside `workspace_root` and outside sensitive directories.
pub fn is_safe_readonly_shell_command_with_workspace(
    arguments: &Value,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> bool {
    if arguments
        .get("env")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
    {
        return false;
    }
    // Git verification modes trigger `git clone --local` / `git checkout`; never auto-allow at L0.
    for git_mode_key in ["baseline_commit", "compare_commit", "delivery_base"] {
        if arguments.get(git_mode_key).is_some_and(|v| !v.is_null()) {
            return false;
        }
    }
    let cwd_norm: Option<String> = match arguments.get("cwd") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw_cwd)) => {
            let trimmed = raw_cwd.trim();
            if trimmed.is_empty() {
                None
            } else {
                if !is_safe_workspace_relative_cwd(trimmed) {
                    return false;
                }
                let norm = normalize_path_for_match(trimmed);
                if norm.is_empty() {
                    None
                } else if norm.split('/').any(|seg| seg == "..")
                    || match_sensitive_path_with_workspace(&norm, extra_deny_paths, workspace_root)
                        .is_some()
                    || !canonical_stays_in_workspace(&norm, workspace_root)
                {
                    return false;
                } else {
                    Some(norm)
                }
            }
        }
        Some(_) => return false,
    };

    let Some(cmd) = arguments.get("command").and_then(Value::as_str) else {
        return false;
    };
    let Some(Ok(argv)) = extract_shell_argv(arguments) else {
        return false;
    };
    let trimmed = cmd.trim();
    if trimmed.is_empty()
        || cmd != trimmed
        || cmd.contains(['\0', '\n', '\r', '"', '\''])
        || argv.iter().any(|a| a.contains('\0'))
    {
        return false;
    }
    let lower_cmd = cmd.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if lower_cmd.ends_with(".bat") || lower_cmd.ends_with(".cmd") {
        return false;
    }

    let rest: Vec<&str> = argv.iter().map(String::as_str).collect();
    for &tok in &rest {
        if match_sensitive_arg_token(tok, cwd_norm.as_deref(), extra_deny_paths, workspace_root)
            .is_some()
        {
            return false;
        }
    }

    let Some(base) = bare_inert_probe_name(cmd) else {
        return false;
    };

    let Some(entry) = INERT_PROBES.iter().find(|e| e.binary == base) else {
        return false;
    };
    match entry.rule {
        ProbeRule::NoArgs => rest.is_empty(),
        ProbeRule::ExactArgv(allowed) => allowed.contains(&rest.as_slice()),
        ProbeRule::FlagPredicate(pred) => rest.iter().all(|a| pred(a)),
        ProbeRule::InertArgs => true,
    }
}
