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

/// Split a shell command into sub-commands using platform-appropriate quoting semantics:
/// on Windows (or explicit `cmd` invocations), checks both POSIX single-quoting and `cmd.exe`
/// (which does not treat `'` as a quote delimiter); on Unix, uses POSIX quoting only.
pub(crate) fn split_shell_subcommands_all_dialects(command: &str) -> Vec<String> {
    let mut out = split_shell_subcommands_with_mode(command, true);
    if should_apply_cmd_dialect(command) {
        for seg in split_shell_subcommands_with_mode(command, false) {
            if !out.contains(&seg) {
                out.push(seg);
            }
        }
    }
    out
}

fn should_apply_cmd_dialect(command: &str) -> bool {
    if cfg!(windows) {
        return true;
    }
    let lower = command.to_ascii_lowercase();
    lower.contains("cmd.exe") || lower.contains("cmd /c") || lower.contains("cmd /k")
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
    if should_apply_cmd_dialect(command) {
        for t in extract_shell_redirect_targets_with_mode(command, false) {
            if !out.contains(&t) {
                out.push(t);
            }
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

fn normalize_cmd_base(raw_tok: &str) -> String {
    let stripped = raw_tok
        .trim_matches(|c| matches!(c, '(' | '{' | ')' | '}' | '"' | '\''))
        .replace('^', "");
    stripped
        .trim_start_matches('\\')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&stripped)
        .to_ascii_lowercase()
}

fn unwrap_launcher_prefix<'a>(tokens: &'a [&'a str]) -> usize {
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = tokens[idx].trim_matches(|c| matches!(c, '(' | '{' | '"' | '\''));
        if !tok.starts_with('-') && tok.contains('=') {
            idx += 1;
            continue;
        }
        let base = normalize_cmd_base(tok);
        if matches!(
            base.as_str(),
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
    idx
}

fn check_hard_deny_tokens(tokens: &[&str]) -> Option<String> {
    let idx = unwrap_launcher_prefix(tokens);
    let &cmd_tok = tokens.get(idx)?;
    let first_owned = normalize_cmd_base(cmd_tok);
    let first = first_owned
        .strip_suffix(".exe")
        .or_else(|| first_owned.strip_suffix(".cmd"))
        .or_else(|| first_owned.strip_suffix(".bat"))
        .unwrap_or(&first_owned);
    let rest_lower: Vec<String> = tokens[idx + 1..]
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let rest: Vec<&str> = rest_lower.iter().map(String::as_str).collect();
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
        for &t in &rest {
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
            "raw block-device write (`dd of=/dev/...`) is blocked by hard-deny policy".to_string(),
        );
    }
    None
}

pub(super) fn cmd_stem(raw_tok: &str) -> String {
    let base = normalize_cmd_base(raw_tok);
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base)
        .to_string()
}

/// Extract inline script payloads passed to shell interpreters (e.g. `sh -c <payload>`,
/// `bash -lc <payload>`, `cmd /c <payload>`, `powershell -Command <payload>`).
pub(super) fn extract_shell_interpreter_payloads<'a>(tokens: &'a [&'a str]) -> Vec<&'a str> {
    let idx = unwrap_launcher_prefix(tokens);
    let Some(&cmd_tok) = tokens.get(idx) else {
        return Vec::new();
    };
    let stem = cmd_stem(cmd_tok);
    if !matches!(
        stem.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "cmd" | "powershell" | "pwsh"
    ) {
        return Vec::new();
    }
    let mut payloads = Vec::new();
    let rest = &tokens[idx + 1..];
    let mut i = 0usize;
    while i < rest.len() {
        let flag = rest[i].to_ascii_lowercase();
        let is_payload_flag = matches!(
            flag.as_str(),
            "-c" | "-lc" | "/c" | "/k" | "-command" | "-comm" | "-e"
        );
        if is_payload_flag {
            if let Some(&payload) = rest.get(i + 1) {
                payloads.push(payload);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    payloads
}

/// Match tokenized command against a tokenized `command_prefix`.
///
/// When `unwrap_launcher` is `true` (used for `Deny`/`Ask` rules), unwraps launcher wrappers
/// (`env`, `timeout`, `nohup`, ...) and compares executable basenames/stems so `/usr/bin/git push`
/// or `env FOO=1 git push` cannot bypass `Deny: git push`.
pub(super) fn matches_command_prefix_tokens(
    tokens: &[&str],
    want: &[&str],
    unwrap_launcher: bool,
) -> bool {
    if want.is_empty() {
        return false;
    }
    let start = if unwrap_launcher {
        unwrap_launcher_prefix(tokens)
    } else {
        0
    };
    let Some(slice) = tokens.get(start..) else {
        return false;
    };
    if slice.len() < want.len() {
        return false;
    }
    let head_matches = if unwrap_launcher {
        cmd_stem(slice[0]) == cmd_stem(want[0])
    } else {
        slice[0] == want[0]
    };
    head_matches && slice[1..want.len()] == want[1..]
}

/// Structurally audit direct `(program, argv)` execution (zero shell parsing on literal data args).
/// Only applies shell lexing to inline script payloads when `program` itself is a shell interpreter.
pub(crate) fn check_hard_deny_direct_argv(
    program: &str,
    argv: &[String],
    extra_deny_paths: &[String],
) -> Option<(String, String)> {
    let mut tokens: Vec<&str> = Vec::with_capacity(1 + argv.len());
    tokens.push(program);
    tokens.extend(argv.iter().map(String::as_str));
    if let Some(reason) = check_hard_deny_tokens(&tokens) {
        return Some(("hard_deny.shell".to_string(), reason));
    }
    for payload in extract_shell_interpreter_payloads(&tokens) {
        if let Some(hit) = check_hard_deny_shell_payload(payload, extra_deny_paths, 0) {
            return Some(hit);
        }
    }
    None
}

pub(crate) fn check_hard_deny_shell_command(
    command: &str,
    extra_deny_paths: &[String],
) -> Option<(String, String)> {
    check_hard_deny_shell_payload(command, extra_deny_paths, 0)
}

fn is_ps_exec_token(raw_lower: &str, head_stem: &str) -> bool {
    matches!(head_stem, "iex" | "invoke-expression")
        || raw_lower.starts_with("iex(")
        || raw_lower.starts_with("invoke-expression(")
}

fn is_ps_download_head(head_stem: &str) -> bool {
    matches!(
        head_stem,
        "irm" | "iwr" | "invoke-restmethod" | "invoke-webrequest"
    )
}

fn token_contains_ps_download(tok: &str) -> bool {
    let trimmed = tok
        .trim_matches(|c| matches!(c, '(' | ')' | '{' | '}' | '$' | ';'))
        .to_ascii_lowercase();
    matches!(
        trimmed.as_str(),
        "irm" | "iwr" | "invoke-restmethod" | "invoke-webrequest"
    ) || trimmed.starts_with("irm(")
        || trimmed.starts_with("iwr(")
        || trimmed.contains("invoke-restmethod")
        || trimmed.contains("invoke-webrequest")
        || trimmed.contains("downloadstring")
}

fn check_hard_deny_shell_payload(
    command: &str,
    extra_deny_paths: &[String],
    depth: u8,
) -> Option<(String, String)> {
    if depth > 2 {
        return None;
    }
    for target in extract_shell_redirect_targets(command) {
        if let Some(hit) = match_sensitive_path(&target, extra_deny_paths) {
            return Some(hit);
        }
    }

    let segments = split_shell_subcommands_all_dialects(command);
    let tokenized: Vec<Vec<String>> = segments
        .iter()
        .map(|seg| tokenize_shell_segment(seg))
        .collect();
    let seg_heads: Vec<(String, String)> = tokenized
        .iter()
        .filter_map(|toks| {
            let refs: Vec<&str> = toks.iter().map(String::as_str).collect();
            let idx = unwrap_launcher_prefix(&refs);
            refs.get(idx).map(|t| (t.to_ascii_lowercase(), cmd_stem(t)))
        })
        .collect();

    let has_downloader = seg_heads
        .iter()
        .any(|(_, stem)| matches!(stem.as_str(), "curl" | "wget"));
    let has_shell_sink = seg_heads.iter().any(|(_, stem)| {
        matches!(
            stem.as_str(),
            "sh" | "bash" | "zsh" | "dash" | "pwsh" | "powershell"
        )
    });
    if has_downloader && has_shell_sink {
        return Some((
            "hard_deny.shell".to_string(),
            "piping remote download directly into a shell interpreter is blocked by hard-deny policy"
                .to_string(),
        ));
    }

    let has_ps_exec_seg = seg_heads
        .iter()
        .any(|(raw, stem)| is_ps_exec_token(raw, stem));
    let has_ps_download_seg = seg_heads.iter().any(|(_, stem)| is_ps_download_head(stem));
    let has_ps_inline_download = tokenized.iter().any(|toks| {
        let refs: Vec<&str> = toks.iter().map(String::as_str).collect();
        let idx = unwrap_launcher_prefix(&refs);
        let Some(&head) = refs.get(idx) else {
            return false;
        };
        let raw_lower = head.to_ascii_lowercase();
        let stem = cmd_stem(head);
        is_ps_exec_token(&raw_lower, &stem)
            && refs[idx..].iter().any(|t| token_contains_ps_download(t))
    });
    if (has_ps_exec_seg && has_ps_download_seg) || has_ps_inline_download {
        return Some((
            "hard_deny.shell".to_string(),
            "PowerShell remote download-and-execute (`iex`/`Invoke-Expression`) is blocked by hard-deny policy"
                .to_string(),
        ));
    }

    for toks in &tokenized {
        let token_refs: Vec<&str> = toks.iter().map(String::as_str).collect();
        if let Some(reason) = check_hard_deny_tokens(&token_refs) {
            return Some(("hard_deny.shell".to_string(), reason));
        }
        for payload in extract_shell_interpreter_payloads(&token_refs) {
            if let Some(hit) = check_hard_deny_shell_payload(payload, extra_deny_paths, depth + 1) {
                return Some(hit);
            }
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
    has_unquoted_redirect_or_substitution_with_mode(command, true)
        || (should_apply_cmd_dialect(command)
            && has_unquoted_redirect_or_substitution_with_mode(command, false))
}

fn has_unquoted_redirect_or_substitution_with_mode(
    command: &str,
    single_quotes_quote: bool,
) -> bool {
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
        if single_quotes_quote && !in_double && ch == '\'' {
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

/// Quote-aware tokenization of a single shell subcommand segment (preserving spaces inside
/// quotes and stripping benign fd-duplication tokens such as `2>&1` / `1>&2`).
pub(super) fn tokenize_shell_segment(seg: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = seg.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\' | '$') {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            i += 1;
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens.retain(|t| !matches!(t.as_str(), "2>&1" | "1>&2" | ">&1" | ">&2"));
    tokens
}

pub(super) fn extract_shell_argv(arguments: &Value) -> Option<Result<Vec<String>, &'static str>> {
    let raw = arguments.get("argv")?;
    if raw.is_null() {
        return None;
    }
    if let Some(items) = raw.as_array() {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(s) = item.as_str() else {
                return Some(Err("malformed shell argv must be a string array"));
            };
            out.push(s.to_string());
        }
        return Some(Ok(out));
    }
    if let Some(text) = raw.as_str() {
        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(text.trim()) {
            return Some(Ok(parsed));
        }
    }
    Some(Err("malformed shell argv must be a string array"))
}
