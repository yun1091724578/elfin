//! Lexical shell compound-command splitting, output-redirection extraction, cross-platform
//! Hard Deny detectors (POSIX + Windows cmd + PowerShell), and verified read-only shell
//! classification.

use super::path::{match_sensitive_path, normalize_path_for_match};
use serde_json::Value;

/// Split a shell command into compound sub-command segments on unquoted shell control operators
/// (`&&`, `||`, `;`, `|`, `&`, `\n`), while also extracting any inline command substitutions
/// (`$(...)` or backticks) so dangerous sub-commands cannot hide behind a benign prefix.
pub fn split_shell_subcommands(command: &str) -> Vec<String> {
    split_shell_subcommands_with_mode(command, true)
}

pub(crate) fn split_shell_subcommands_all_dialects(command: &str) -> Vec<String> {
    let mut out = split_shell_subcommands_with_mode(command, true);
    for seg in split_shell_subcommands_with_mode(command, false) {
        if !out.contains(&seg) {
            out.push(seg);
        }
    }
    out
}

fn split_shell_subcommands_with_mode(command: &str, single_quotes_quote: bool) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            current.push(ch);
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() {
            current.push(ch);
            current.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            current.push(ch);
            i += 1;
            continue;
        }
        if single_quotes_quote && !in_double && ch == '\'' {
            in_single = true;
            current.push(ch);
            i += 1;
            continue;
        }
        // Extract `$( ... )` command substitution (works both unquoted and inside double quotes),
        // tracking nested quotes and escapes so `echo $(echo ")" && sudo id)` does not close early.
        if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
            let mut depth = 1usize;
            let mut j = i + 2;
            let mut inner = String::new();
            let mut sub_single = false;
            let mut sub_double = false;
            while j < chars.len() && depth > 0 {
                let c = chars[j];
                if sub_single {
                    if c == '\'' {
                        sub_single = false;
                    }
                    inner.push(c);
                    j += 1;
                    continue;
                }
                if c == '\\' && j + 1 < chars.len() {
                    inner.push(c);
                    inner.push(chars[j + 1]);
                    j += 2;
                    continue;
                }
                if c == '"' {
                    sub_double = !sub_double;
                    inner.push(c);
                    j += 1;
                    continue;
                }
                if !sub_double && c == '\'' {
                    sub_single = true;
                    inner.push(c);
                    j += 1;
                    continue;
                }
                if !sub_double && c == '(' {
                    depth += 1;
                    inner.push('(');
                } else if !sub_double && c == ')' {
                    depth -= 1;
                    if depth > 0 {
                        inner.push(')');
                    }
                } else {
                    inner.push(c);
                }
                j += 1;
            }
            for sub in split_shell_subcommands(&inner) {
                segments.push(sub);
            }
            current.push(' ');
            i = j;
            continue;
        }
        // Extract backtick command substitution.
        if ch == '`' {
            let mut j = i + 1;
            let mut inner = String::new();
            while j < chars.len() && chars[j] != '`' {
                inner.push(chars[j]);
                j += 1;
            }
            for sub in split_shell_subcommands(&inner) {
                segments.push(sub);
            }
            current.push(' ');
            i = if j < chars.len() { j + 1 } else { j };
            continue;
        }
        if !in_double {
            if ch == ';' || ch == '\n' {
                push_trimmed(&mut segments, &mut current);
                i += 1;
                continue;
            }
            if (ch == '&' || ch == '|') && i + 1 < chars.len() && chars[i + 1] == ch {
                push_trimmed(&mut segments, &mut current);
                i += 2;
                continue;
            }
            // Split single background `&` unless part of a redirection (`2>&1`, `<&0`, `&>`).
            if ch == '&' {
                let prev = current.chars().last();
                let next = chars.get(i + 1).copied();
                let is_redirect = matches!(prev, Some('>' | '<')) || matches!(next, Some('>'));
                if !is_redirect {
                    push_trimmed(&mut segments, &mut current);
                    i += 1;
                    continue;
                }
            }
            if ch == '|' {
                push_trimmed(&mut segments, &mut current);
                i += 1;
                continue;
            }
        }
        current.push(ch);
        i += 1;
    }
    push_trimmed(&mut segments, &mut current);
    segments
}

fn push_trimmed(out: &mut Vec<String>, buf: &mut String) {
    let trimmed = buf.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    buf.clear();
}

/// Extract unquoted output-redirection targets (`>`, `>>`, `1>`, `2>`, `&>`) from a shell command
/// so `echo SECRET=1 > .env` or `cat x >> .git/hooks/pre-commit` cannot bypass sensitive-path Hard Deny.
pub fn extract_shell_redirect_targets(command: &str) -> Vec<String> {
    let mut out = extract_shell_redirect_targets_with_mode(command, true);
    for t in extract_shell_redirect_targets_with_mode(command, false) {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn extract_shell_redirect_targets_with_mode(
    command: &str,
    single_quotes_quote: bool,
) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut targets = Vec::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if single_quotes_quote && !in_double && ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if !in_double && ch == '>' {
            i += 1;
            if i < chars.len() && chars[i] == '>' {
                i += 1;
            }
            if i < chars.len() && chars[i] == '&' {
                i += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            let mut tok = String::new();
            let mut q_single = false;
            let mut q_double = false;
            while i < chars.len() {
                let c = chars[i];
                if q_single {
                    if c == '\'' {
                        q_single = false;
                    } else {
                        tok.push(c);
                    }
                    i += 1;
                    continue;
                }
                if q_double {
                    if c == '"' {
                        q_double = false;
                    } else if c == '\\' && i + 1 < chars.len() {
                        tok.push(chars[i + 1]);
                        i += 2;
                        continue;
                    } else {
                        tok.push(c);
                    }
                    i += 1;
                    continue;
                }
                if c == '\'' {
                    q_single = true;
                    i += 1;
                    continue;
                }
                if c == '"' {
                    q_double = true;
                    i += 1;
                    continue;
                }
                if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '\n' | '\r' | '<' | '>') {
                    break;
                }
                tok.push(c);
                i += 1;
            }
            let lower = tok.to_ascii_lowercase();
            if !tok.is_empty() && lower != "/dev/null" && lower != "nul" {
                let norm = normalize_path_for_match(&tok);
                if !norm.is_empty() {
                    targets.push(norm);
                }
            }
            continue;
        }
        i += 1;
    }
    targets
}

pub(crate) fn check_hard_deny_shell_command(command: &str) -> Option<String> {
    let lower_full = command.to_ascii_lowercase();
    if (lower_full.contains("curl ") || lower_full.contains("wget "))
        && (lower_full.contains("| sh")
            || lower_full.contains("|sh")
            || lower_full.contains("| bash")
            || lower_full.contains("|bash")
            || lower_full.contains("| pwsh")
            || lower_full.contains("| powershell"))
    {
        return Some(
            "piping remote download directly into a shell interpreter is blocked by hard-deny policy"
                .to_string(),
        );
    }
    if (lower_full.contains("iex ")
        || lower_full.contains("iex(")
        || lower_full.contains("| iex")
        || lower_full.contains("|iex")
        || lower_full.contains("invoke-expression"))
        && (lower_full.contains("irm ")
            || lower_full.contains("irm(")
            || lower_full.contains("iwr ")
            || lower_full.contains("invoke-restmethod")
            || lower_full.contains("invoke-webrequest")
            || lower_full.contains("downloadstring"))
    {
        return Some(
            "PowerShell remote download-and-execute (`iex`/`Invoke-Expression`) is blocked by hard-deny policy"
                .to_string(),
        );
    }

    for seg in split_shell_subcommands_all_dialects(command) {
        let lower = seg.to_ascii_lowercase();
        let tokens: Vec<&str> = lower.split_whitespace().collect();
        let mut idx = 0usize;
        while idx < tokens.len() {
            let tok = tokens[idx].trim_matches(|c| matches!(c, '(' | '{' | '"' | '\''));
            if !tok.starts_with('-') && tok.contains('=') {
                idx += 1;
                continue;
            }
            let cleaned_tok = tok.replace('^', "").replace('\\', "/");
            let base = cleaned_tok.rsplit('/').next().unwrap_or(&cleaned_tok);
            if matches!(
                base,
                "env" | "command" | "builtin" | "nohup" | "time" | "exec" | "nice" | "stdbuf"
            ) {
                idx += 1;
                while idx < tokens.len() {
                    let next = tokens[idx];
                    if matches!(next, "-u" | "-c" | "-n" | "--unset") {
                        idx += 2;
                    } else if next.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
            if base == "timeout" {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
                if idx < tokens.len()
                    && tokens[idx]
                        .trim_end_matches(['s', 'm', 'h', 'd'])
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == '.')
                {
                    idx += 1;
                }
                continue;
            }
            break;
        }
        let Some(&cmd_tok) = tokens.get(idx) else {
            continue;
        };
        let stripped_cmd = cmd_tok
            .trim_matches(|c| matches!(c, '(' | '{' | ')' | '}' | '"' | '\''))
            .replace('^', "");
        let first_owned = stripped_cmd
            .trim_start_matches('\\')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&stripped_cmd)
            .to_string();
        let first = first_owned.as_str();
        let rest = &tokens[idx + 1..];
        if matches!(
            first,
            "sudo" | "su" | "doas" | "mkfs" | "fdisk" | "parted" | "format-volume" | "clear-disk"
        ) {
            return Some(format!(
                "privileged or disk-formatting command `{first}` is blocked by hard-deny policy"
            ));
        }
        if matches!(first, "remove-item" | "ri") {
            let has_recurse = rest
                .iter()
                .any(|t| matches!(*t, "-r" | "-recurse" | "-rec"));
            let has_force = rest.iter().any(|t| matches!(*t, "-f" | "-fo" | "-force"));
            let has_dangerous_target = rest
                .iter()
                .any(|t| is_root_or_home_target(t.trim_matches(['"', '\''])));
            if has_recurse && has_force && has_dangerous_target {
                return Some(
                    "destructive PowerShell recursive delete (`Remove-Item -Recurse -Force`) is blocked by hard-deny policy"
                        .to_string(),
                );
            }
        }
        if matches!(first, "del" | "erase" | "rd" | "rmdir") {
            let has_s = rest.iter().any(|t| *t == "/s" || t.contains("/s/"));
            let has_q = rest.iter().any(|t| *t == "/q" || t.contains("/q"));
            let has_dangerous_target = rest.iter().any(|t| {
                let target = t.trim_matches(['"', '\'']);
                is_root_or_home_target(target) || matches!(target, "*" | "*.*")
            });
            if has_s && has_q && has_dangerous_target {
                return Some(
                    "destructive Windows recursive delete (`del/rd /s /q`) is blocked by hard-deny policy"
                        .to_string(),
                );
            }
        }
        if first == "rm" {
            let mut has_recursive = false;
            let mut has_force = false;
            let mut end_of_flags = false;
            let mut has_dangerous_target = false;
            for &t in rest {
                if !end_of_flags && t == "--" {
                    end_of_flags = true;
                    continue;
                }
                if !end_of_flags && t.starts_with("--") {
                    if t == "--recursive" {
                        has_recursive = true;
                    } else if t == "--force" {
                        has_force = true;
                    }
                    continue;
                }
                if !end_of_flags && t.starts_with('-') && t.len() > 1 {
                    if t[1..].contains('r') {
                        has_recursive = true;
                    }
                    if t[1..].contains('f') {
                        has_force = true;
                    }
                    continue;
                }
                let trimmed_target = t.trim_matches(['"', '\'']);
                if is_root_or_home_target(trimmed_target) {
                    has_dangerous_target = true;
                }
            }
            if has_recursive && has_force && has_dangerous_target {
                return Some(
                    "destructive root/home recursive delete (`rm -rf`) is blocked by hard-deny policy"
                        .to_string(),
                );
            }
        }
        if first == "dd"
            && rest
                .iter()
                .any(|t| t.trim_matches(['"', '\'']).starts_with("of=/dev/"))
        {
            return Some(
                "raw block-device write (`dd of=/dev/...`) is blocked by hard-deny policy"
                    .to_string(),
            );
        }
    }
    None
}

fn is_root_or_home_target(target: &str) -> bool {
    if matches!(
        target,
        "/" | "//"
            | "/."
            | "/*"
            | "\\"
            | "\\*"
            | "~"
            | "~/*"
            | "$home"
            | "$home/*"
            | "%userprofile%"
            | "/etc"
            | "/etc/*"
    ) {
        return true;
    }
    let bytes = target.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(&target[2..], "" | "\\" | "/" | "\\*" | "/*")
}

pub(crate) fn has_unquoted_redirect_or_substitution(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '`' || (ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(') {
            return true;
        }
        if !in_double && ch == '<' {
            return true;
        }
        if !in_double && ch == '>' {
            // Allow benign fd duplication like `2>&1` or `1>&2` without treating it as a file redirect.
            let is_fd_dup = chars.get(i + 1) == Some(&'&')
                && chars.get(i + 2).is_some_and(char::is_ascii_digit);
            if !is_fd_dup {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` if a `shell` invocation is strictly read-only and safe to auto-allow without
/// prompting (eliminating approval fatigue for everyday diagnostic commands like `git status`,
/// `git diff`, `git log`, `rg`, `ls`, `dir`, `rustc --version`).
pub fn is_safe_readonly_shell_command(arguments: &Value, extra_deny_paths: &[String]) -> bool {
    if arguments.get("argv").is_some() {
        return false;
    }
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
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    // Fail-closed on any redirection operator (`>` / `<`) anywhere in the command (even inside
    // single quotes, because Windows `cmd.exe` does not treat `'` as a quoting delimiter), as well
    // as any command substitution (`$(...)` or backticks).
    if trimmed.contains('>')
        || trimmed.contains('<')
        || has_unquoted_redirect_or_substitution(trimmed)
    {
        return false;
    }
    let posix_subcmds = split_shell_subcommands_with_mode(trimmed, true);
    let cmd_subcmds = split_shell_subcommands_with_mode(trimmed, false);
    if posix_subcmds.is_empty() || cmd_subcmds.is_empty() {
        return false;
    }
    posix_subcmds
        .iter()
        .all(|seg| is_single_readonly_subcommand(seg, extra_deny_paths))
        && cmd_subcmds
            .iter()
            .all(|seg| is_single_readonly_subcommand(seg, extra_deny_paths))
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

fn is_single_readonly_subcommand(seg: &str, extra_deny_paths: &[String]) -> bool {
    let tokens: Vec<&str> = seg.split_whitespace().collect();
    let Some(&raw_cmd) = tokens.first() else {
        return false;
    };
    let rest = &tokens[1..];
    for &tok in rest {
        let cleaned = tok.trim_matches(['"', '\'']);
        let norm = normalize_path_for_match(cleaned);
        if !norm.is_empty() && match_sensitive_path(&norm, extra_deny_paths).is_some() {
            return false;
        }
        if let Some((_, rhs)) = cleaned.rsplit_once(':') {
            let rhs_norm = normalize_path_for_match(rhs);
            if !rhs_norm.is_empty() && match_sensitive_path(&rhs_norm, extra_deny_paths).is_some() {
                return false;
            }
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
        let mut saw_pattern = false;
        let mut end_of_flags = false;
        for &t in rest {
            if base == "rg" {
                let l = t.to_ascii_lowercase();
                if l == "--pre"
                    || l.starts_with("--pre=")
                    || l == "--pre-glob"
                    || l.starts_with("--pre-glob=")
                {
                    return false;
                }
            }
            if !end_of_flags && t == "--" {
                end_of_flags = true;
                continue;
            }
            if !end_of_flags && t.starts_with('-') {
                continue;
            }
            if !saw_pattern {
                saw_pattern = true;
                continue;
            }
            if !is_safe_workspace_relative_arg(t) {
                return false;
            }
        }
        return true;
    }

    if matches!(
        base,
        "ls" | "dir"
            | "tree"
            | "cat"
            | "type"
            | "head"
            | "tail"
            | "wc"
            | "cut"
            | "tr"
            | "stat"
            | "file"
            | "nl"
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
    // Skip optional toolchain override (`+stable`, `+nightly`) and global read-only flags.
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
        "fmt" => {
            // `cargo fmt` only counts as read-only when `--check` is explicitly passed.
            sub_args.contains(&"--check")
        }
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
    // Reject git flags that execute external helpers, read outside repo, or write output files.
    if sub_args.iter().any(|a| {
        matches!(
            *a,
            "--ext-diff"
                | "--textconv"
                | "--output"
                | "--upload-pack"
                | "--receive-pack"
                | "--no-index"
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
