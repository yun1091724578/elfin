//! Verified L0 read-only shell command classification — strictly direct `argv` ONLY.
//!
//! Security boundary: string shell commands (`cmd /D /S /C`, `pwsh -Command`, `sh -c`) are NEVER
//! auto-allowed at L0 because hand-rolled string lexing cannot soundly predict OS shell quoting,
//! escaping (`\` vs `^` vs `` ` ``), variable expansion, or provider aliases (`cat env:KEY`).
//! Only structured direct-exec `argv` invocations (zero shell interpreter) qualify for L0.

use super::shell::match_sensitive_arg_token;
use super::shell_lex::extract_shell_argv;
use serde_json::Value;

/// Returns `true` if a `shell` invocation is a direct `argv` execution (no OS shell interpreter)
/// of a strictly read-only, workspace-confined command safe to auto-allow at L0 (0ms, 0 tokens).
pub fn is_safe_readonly_shell_command(arguments: &Value, extra_deny_paths: &[String]) -> bool {
    if arguments
        .get("env")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
    {
        return false;
    }
    let Some(cmd) = arguments.get("command").and_then(Value::as_str) else {
        return false;
    };
    // Direct `argv` execution ONLY: reject omitted/null/malformed `argv` so no arbitrary shell
    // string can ever receive L0 zero-approval auto-allow.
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
    // Mirror `elfin-tools` direct-exec validation: Windows batch scripts invoke `cmd.exe`.
    let lower_cmd = cmd.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if lower_cmd.ends_with(".bat") || lower_cmd.ends_with(".cmd") {
        return false;
    }

    let mut tokens: Vec<&str> = Vec::with_capacity(1 + argv.len());
    tokens.push(cmd);
    tokens.extend(argv.iter().map(String::as_str));
    is_single_readonly_tokens(&tokens, extra_deny_paths)
}

fn is_safe_workspace_relative_arg(raw: &str) -> bool {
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
    if tok.contains('$')
        || tok.contains('%')
        || tok.contains('*')
        || tok.contains('?')
        || tok.contains('[')
    {
        return false;
    }
    !tok.split(['/', '\\']).any(|seg| seg == "..")
}

fn short_flag_cluster_contains(flag: &str, needles: &[char]) -> bool {
    flag.starts_with('-')
        && !flag.starts_with("--")
        && flag.len() > 1
        && flag[1..].chars().any(|c| needles.contains(&c))
}

fn is_single_readonly_tokens(tokens: &[&str], extra_deny_paths: &[String]) -> bool {
    let Some(&raw_cmd) = tokens.first() else {
        return false;
    };
    let rest = &tokens[1..];
    for &tok in rest {
        if match_sensitive_arg_token(tok, extra_deny_paths).is_some() {
            return false;
        }
    }
    let base = raw_cmd
        .trim_matches(['"', '\''])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw_cmd)
        .to_ascii_lowercase();
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base);

    if base == "sort" {
        // `sort -o <file>` / `sort --output=<file>` writes to disk.
        let writes_output = rest.iter().any(|t| {
            let l = t.to_ascii_lowercase();
            l == "-o" || l.starts_with("-o") || l == "--output" || l.starts_with("--output=")
        });
        return !writes_output
            && rest
                .iter()
                .filter(|t| !t.starts_with('-'))
                .all(|t| is_safe_workspace_relative_arg(t));
    }

    if base == "uniq" {
        let mut positional = 0usize;
        for &t in rest {
            if t.starts_with('-') {
                continue;
            }
            if !is_safe_workspace_relative_arg(t) {
                return false;
            }
            positional += 1;
            if positional > 1 {
                return false;
            }
        }
        return true;
    }

    if matches!(base, "rg" | "grep" | "findstr") {
        // Custom non-dotfile hard-deny globs (e.g. `secrets.json`) would be searched recursively
        // by `rg` even without `--hidden`; escalate to approval when configured.
        if base == "rg" && !extra_deny_paths.is_empty() {
            return false;
        }
        let mut saw_pattern = false;
        let mut end_of_flags = false;
        let mut i = 0usize;
        while i < rest.len() {
            let t = rest[i];
            if !end_of_flags && t == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if base == "rg" && !end_of_flags {
                let l = t.to_ascii_lowercase();
                if l == "--pre"
                    || l.starts_with("--pre=")
                    || l == "--pre-glob"
                    || l.starts_with("--pre-glob=")
                    || l == "--hidden"
                    || l == "--unrestricted"
                    || l == "--no-ignore"
                    || l.starts_with("--no-ignore-")
                    || short_flag_cluster_contains(t, &['.', 'u'])
                {
                    return false;
                }
            }
            if matches!(base, "grep" | "findstr") && !end_of_flags {
                let l = t.to_ascii_lowercase();
                if l == "--recursive"
                    || l == "--dereference-recursive"
                    || l == "--directories=recurse"
                    || l == "/s"
                    || short_flag_cluster_contains(t, &['r', 'R'])
                {
                    return false;
                }
                if l == "-d"
                    && rest
                        .get(i + 1)
                        .is_some_and(|v| v.eq_ignore_ascii_case("recurse"))
                {
                    return false;
                }
            }
            if !end_of_flags && t.starts_with('-') {
                if matches!(t, "-e" | "--regexp") {
                    saw_pattern = true;
                    i += 2;
                    continue;
                }
                if t.starts_with("--regexp=") {
                    saw_pattern = true;
                    i += 1;
                    continue;
                }
                if matches!(
                    t,
                    "-C" | "-A"
                        | "-B"
                        | "-m"
                        | "-g"
                        | "--glob"
                        | "--iglob"
                        | "-t"
                        | "--type"
                        | "-T"
                        | "--type-not"
                        | "--max-count"
                        | "--max-depth"
                        | "-j"
                        | "--threads"
                        | "--color"
                        | "--sort"
                        | "--sortr"
                        | "-d"
                ) {
                    i += 2;
                    continue;
                }
                if matches!(t, "-f" | "--file") {
                    if let Some(&p) = rest.get(i + 1) {
                        if !is_safe_workspace_relative_arg(p) {
                            return false;
                        }
                    }
                    saw_pattern = true;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if !saw_pattern {
                saw_pattern = true;
                i += 1;
                continue;
            }
            if !is_safe_workspace_relative_arg(t) {
                return false;
            }
            i += 1;
        }
        return true;
    }

    if base == "tr" {
        return true;
    }

    if base == "cut" {
        let mut i = 0usize;
        let mut end_of_flags = false;
        while i < rest.len() {
            let t = rest[i];
            if !end_of_flags && t == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if !end_of_flags && matches!(t, "-d" | "-f" | "-c" | "-b") {
                i += 2;
                continue;
            }
            if !end_of_flags && t.starts_with('-') {
                i += 1;
                continue;
            }
            if !is_safe_workspace_relative_arg(t) {
                return false;
            }
            i += 1;
        }
        return true;
    }

    if matches!(
        base,
        "ls" | "tree" | "cat" | "head" | "tail" | "wc" | "stat" | "file" | "nl"
    ) {
        return rest
            .iter()
            .filter(|t| !t.starts_with('-'))
            .all(|t| is_safe_workspace_relative_arg(t));
    }

    if matches!(
        base,
        "pwd"
            | "echo"
            | "printf"
            | "which"
            | "where"
            | "uname"
            | "whoami"
            | "hostname"
            | "date"
            | "true"
            | "false"
            | "test"
            | "["
            | "basename"
            | "dirname"
            | "realpath"
            | "readlink"
    ) {
        return true;
    }

    if base == "git" {
        return is_readonly_git_invocation(rest);
    }

    if base == "cargo" {
        return is_readonly_cargo_invocation(rest);
    }

    if matches!(
        base,
        "rustc"
            | "rustup"
            | "node"
            | "npm"
            | "pnpm"
            | "yarn"
            | "python"
            | "python3"
            | "pip"
            | "go"
            | "java"
            | "javac"
            | "dotnet"
            | "gcc"
            | "clang"
            | "make"
            | "cmake"
    ) {
        return rest.len() == 1 && matches!(rest[0], "--version" | "-V" | "-v" | "version");
    }

    false
}

/// Strictly verify read-only `cargo` invocations (`cargo --version`, `cargo fmt --check`,
/// `cargo metadata`, `cargo tree`, `cargo pkgid`, `cargo locate-project`, `cargo read-manifest`)
/// while rejecting `build.rs`-executing subcommands (`check`, `clippy`) and `--config` overrides.
fn is_readonly_cargo_invocation(args: &[&str]) -> bool {
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx];
        if tok.starts_with('+')
            || matches!(
                tok,
                "--locked" | "--offline" | "--frozen" | "-q" | "--quiet" | "-v" | "-vv"
            )
        {
            idx += 1;
            continue;
        }
        break;
    }
    let Some(&sub) = args.get(idx) else {
        return false;
    };
    let sub_args = &args[idx + 1..];
    if args
        .iter()
        .any(|a| *a == "--config" || a.starts_with("--config="))
    {
        return false;
    }
    for w in sub_args.windows(2) {
        if w[0] == "--manifest-path" && !is_safe_workspace_relative_arg(w[1]) {
            return false;
        }
    }
    if sub_args.iter().any(|a| {
        a.strip_prefix("--manifest-path=")
            .is_some_and(|p| !is_safe_workspace_relative_arg(p))
    }) {
        return false;
    }
    match sub {
        "--version" | "-V" | "version" => sub_args.is_empty(),
        "fmt" => sub_args.contains(&"--check"),
        "metadata" | "tree" | "pkgid" | "locate-project" | "read-manifest" => {
            !sub_args.iter().any(|a| {
                matches!(
                    *a,
                    "--fix" | "--allow-dirty" | "--allow-staged" | "--allow-no-vcs"
                )
            })
        }
        _ => false,
    }
}

fn is_readonly_git_invocation(args: &[&str]) -> bool {
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx];
        if matches!(
            tok,
            "-C" | "-c" | "--config" | "--config-env" | "--exec-path" | "--git-dir" | "--work-tree"
        ) || tok.starts_with("-c")
            || tok.starts_with("-C")
            || tok.starts_with("--config=")
            || tok.starts_with("--config-env=")
            || tok.starts_with("--exec-path=")
            || tok.starts_with("--git-dir=")
            || tok.starts_with("--work-tree=")
        {
            return false;
        }
        if matches!(tok, "--no-pager" | "-P" | "--paginate") {
            idx += 1;
            continue;
        }
        break;
    }
    let Some(&sub) = args.get(idx) else {
        return false;
    };
    let sub_args = &args[idx + 1..];
    // Reject git flags that execute external helpers, read outside repo, scan untracked dotfiles,
    // or write output files.
    if sub_args.iter().any(|a| {
        matches!(
            *a,
            "--ext-diff"
                | "--textconv"
                | "--output"
                | "--upload-pack"
                | "--receive-pack"
                | "--no-index"
                | "--untracked"
        ) || a.starts_with("--output=")
            || a.starts_with("--upload-pack=")
            || a.starts_with("--receive-pack=")
    }) {
        return false;
    }
    match sub {
        "status" | "diff" | "log" | "show" | "rev-parse" | "ls-files" | "ls-tree" | "describe"
        | "blame" | "shortlog" | "grep" | "--version" | "version" => true,
        "branch" => !sub_args.iter().any(|a| {
            matches!(
                *a,
                "-d" | "-D"
                    | "-m"
                    | "-M"
                    | "-c"
                    | "-C"
                    | "-f"
                    | "--delete"
                    | "--move"
                    | "--copy"
                    | "--force"
            ) || !a.starts_with('-')
        }),
        "tag" => sub_args.is_empty() || sub_args.iter().all(|a| matches!(*a, "-l" | "--list")),
        "remote" => {
            sub_args.is_empty() || sub_args.iter().all(|a| matches!(*a, "-v" | "--verbose"))
        }
        _ => false,
    }
}
