//! Shell Hard-Deny policy auditing (destructive commands, cross-tool sensitive-path arguments,
//! download-to-shell pipes, PowerShell `iex`, nested interpreter payloads) and prefix matching.
//!
//! Lexical primitives (`ShellDialect`, subcommand splitting, redirect extraction, tokenization,
//! inert-syntax gating) live in [`super::shell_lex`].

use super::path::{
    compose_cwd_path, match_sensitive_path_with_workspace, normalize_path_for_match,
};
use super::shell_lex::{
    extract_shell_redirect_targets_with_forced, split_shell_subcommands_with_dialects_checked,
    tokenize_shell_segment_with_dialect, ShellDialect,
};

use base64::Engine as _;
use std::borrow::Cow;

pub(super) const MAX_INTERPRETER_NESTING_DEPTH: u8 = 2;

/// Inline script payload extracted from a nested shell interpreter invocation.
pub(super) enum ExtractedShellPayload<'a> {
    Inline(ShellDialect, Cow<'a, str>),
    UnauditableEncoded(String),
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
        let has_dangerous_target = rest.iter().any(|t| is_catastrophic_delete_target(t));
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
        let has_dangerous_target = rest.iter().any(|t| is_catastrophic_delete_target(t));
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
            if is_catastrophic_delete_target(t) {
                has_dangerous_target = true;
            }
        }
        if has_recursive && has_force && has_dangerous_target {
            return Some(
                "destructive root/home/wildcard recursive delete (`rm -rf`) is blocked by hard-deny policy"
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

/// Audit a single shell argument token against sensitive-path Hard Deny rules, including
/// attached prefixes (`--file=.env`, `if=.env`, `@.env`, `HEAD:.env`, `<.env`, `>.env`),
/// composing with optional `cwd` and resolving symlinks against `workspace_root`.
pub(super) fn match_sensitive_arg_token(
    raw_tok: &str,
    cwd: Option<&str>,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> Option<(String, String)> {
    let cleaned = raw_tok.trim_matches(['"', '\'']);
    if cleaned.is_empty() {
        return None;
    }
    let check_candidate = |cand: &str| {
        let trimmed = cand.trim_matches(['"', '\'']);
        let norm = normalize_path_for_match(trimmed);
        if norm.is_empty() {
            return None;
        }
        if let Some(hit) =
            match_sensitive_path_with_workspace(&norm, extra_deny_paths, workspace_root)
        {
            return Some(hit);
        }
        if let Some(dir) = cwd {
            let composed = compose_cwd_path(Some(dir), trimmed);
            if !composed.is_empty() && composed != norm {
                if let Some(hit) =
                    match_sensitive_path_with_workspace(&composed, extra_deny_paths, workspace_root)
                {
                    return Some(hit);
                }
            }
        }
        None
    };
    if let Some(hit) = check_candidate(cleaned) {
        return Some(hit);
    }
    if let Some(rest) = cleaned.strip_prefix('@') {
        if let Some(hit) = check_candidate(rest) {
            return Some(hit);
        }
    }
    let stripped_fd = cleaned.trim_start_matches(|c: char| c.is_ascii_digit());
    let after_prefix = stripped_fd.strip_prefix('&').unwrap_or(stripped_fd);
    let after_angles = after_prefix.trim_start_matches(['<', '>']);
    if after_angles.len() < after_prefix.len() {
        let target = after_angles.trim_start_matches(['&', '|']);
        if !target.is_empty() {
            if let Some(hit) = check_candidate(target) {
                return Some(hit);
            }
        }
    }
    if let Some((_, rhs)) = cleaned.split_once('=') {
        let rhs_clean = rhs.strip_prefix('@').unwrap_or(rhs);
        if let Some(hit) = check_candidate(rhs_clean) {
            return Some(hit);
        }
    }
    if let Some((lhs, rhs)) = cleaned.rsplit_once(':') {
        let is_drive_letter = lhs.len() == 1
            && lhs.as_bytes()[0].is_ascii_alphabetic()
            && rhs.starts_with(['/', '\\']);
        if !is_drive_letter {
            if let Some(hit) = check_candidate(rhs) {
                return Some(hit);
            }
        }
    }
    None
}

/// Enforce the same sensitive-path Hard Deny boundary on `shell` / `proc_start` arguments as on
/// `read_file` / `edit_file` / `apply_patch` (blocking `cat .env`, `type .env`, `Get-Content .env`,
/// `git show HEAD:.env`, `curl -d @.env`, etc., while preserving legitimate `git commit -m <msg>`
/// prose and `rg`/`grep`/`findstr` search-pattern tokens).
fn check_hard_deny_sensitive_args(
    tokens: &[&str],
    cwd: Option<&str>,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> Option<(String, String)> {
    let idx = unwrap_launcher_prefix(tokens);
    let &cmd_tok = tokens.get(idx)?;
    let stem = cmd_stem(cmd_tok);
    let args = &tokens[idx + 1..];

    if stem == "git" {
        let mut sub_idx = 0usize;
        while sub_idx < args.len() && args[sub_idx].starts_with('-') {
            if matches!(
                args[sub_idx],
                "-C" | "-c"
                    | "--config"
                    | "--config-env"
                    | "--exec-path"
                    | "--git-dir"
                    | "--work-tree"
            ) {
                if let Some(&val) = args.get(sub_idx + 1) {
                    if let Some(hit) =
                        match_sensitive_arg_token(val, cwd, extra_deny_paths, workspace_root)
                    {
                        return Some(hit);
                    }
                }
                sub_idx += 2;
            } else {
                if let Some(hit) =
                    match_sensitive_arg_token(args[sub_idx], cwd, extra_deny_paths, workspace_root)
                {
                    return Some(hit);
                }
                sub_idx += 1;
            }
        }
        let is_commit = args.get(sub_idx).is_some_and(|s| *s == "commit");
        let mut i = sub_idx;
        while i < args.len() {
            let tok = args[i];
            if is_commit && matches!(tok, "-m" | "--message") {
                i += 2;
                continue;
            }
            if is_commit && tok.starts_with("--message=") {
                i += 1;
                continue;
            }
            if let Some(hit) = match_sensitive_arg_token(tok, cwd, extra_deny_paths, workspace_root)
            {
                return Some(hit);
            }
            i += 1;
        }
        return None;
    }

    if matches!(stem.as_str(), "rg" | "grep" | "findstr") {
        let mut saw_pattern = false;
        let mut end_of_flags = false;
        let mut i = 0usize;
        while i < args.len() {
            let tok = args[i];
            if !end_of_flags && tok == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if !end_of_flags && tok.starts_with('-') {
                if matches!(tok, "-e" | "--regexp") {
                    saw_pattern = true;
                    i += 2;
                    continue;
                }
                if tok.starts_with("--regexp=") {
                    saw_pattern = true;
                    i += 1;
                    continue;
                }
                if matches!(tok, "-f" | "--file") {
                    if let Some(&p) = args.get(i + 1) {
                        if let Some(hit) =
                            match_sensitive_arg_token(p, cwd, extra_deny_paths, workspace_root)
                        {
                            return Some(hit);
                        }
                    }
                    saw_pattern = true;
                    i += 2;
                    continue;
                }
                if let Some(hit) =
                    match_sensitive_arg_token(tok, cwd, extra_deny_paths, workspace_root)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if !saw_pattern {
                saw_pattern = true;
                i += 1;
                continue;
            }
            if let Some(hit) = match_sensitive_arg_token(tok, cwd, extra_deny_paths, workspace_root)
            {
                return Some(hit);
            }
            i += 1;
        }
        return None;
    }

    for &tok in args {
        if let Some(hit) = match_sensitive_arg_token(tok, cwd, extra_deny_paths, workspace_root) {
            return Some(hit);
        }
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

fn decode_powershell_encoded_command(raw: &str) -> Result<String, String> {
    let cleaned = raw.trim().trim_matches(['"', '\'']).trim();
    if cleaned.is_empty() {
        return Err("empty PowerShell -EncodedCommand payload".to_string());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .map_err(|_| "invalid Base64 in PowerShell -EncodedCommand payload".to_string())?;
    let (pairs, rem) = bytes.as_chunks::<2>();
    if pairs.is_empty() || !rem.is_empty() {
        return Err("odd or empty UTF-16LE byte length in PowerShell -EncodedCommand".to_string());
    }
    let u16s: Vec<u16> = pairs
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk))
        .collect();
    String::from_utf16(&u16s)
        .map_err(|_| "invalid UTF-16LE sequence in PowerShell -EncodedCommand".to_string())
}

fn join_tail_payload<'a>(tail: &'a [&'a str]) -> Option<Cow<'a, str>> {
    match tail {
        [] => None,
        [single] => Some(Cow::Borrowed(single)),
        many => Some(Cow::Owned(many.join(" "))),
    }
}

fn is_ps_flag_prefix(norm_flag: &str, full: &str, min_len: usize) -> bool {
    norm_flag.len() >= min_len && full.starts_with(norm_flag)
}

fn extract_posix_interpreter_payload<'a>(rest: &'a [&'a str]) -> Option<ExtractedShellPayload<'a>> {
    let mut i = 0usize;
    let mut saw_c = false;
    while i < rest.len() {
        let raw = rest[i];
        if matches!(raw, "--" | "-" | "+") {
            i += 1;
            break;
        }
        if raw.starts_with("--") {
            if matches!(raw, "--rcfile" | "--init-file") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if (raw.starts_with('-') || raw.starts_with('+'))
            && raw.len() >= 2
            && raw[1..].bytes().all(|b| b.is_ascii_alphabetic())
        {
            let flags = &raw[1..];
            if raw.starts_with('-') && flags.contains('c') {
                saw_c = true;
            }
            if flags.ends_with('o') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        break;
    }
    if saw_c {
        rest.get(i).map(|&payload| {
            ExtractedShellPayload::Inline(ShellDialect::Posix, Cow::Borrowed(payload))
        })
    } else {
        None
    }
}

fn extract_cmd_interpreter_payload<'a>(rest: &'a [&'a str]) -> Option<ExtractedShellPayload<'a>> {
    let mut i = 0usize;
    while i < rest.len() {
        let raw = rest[i];
        let lower = raw.to_ascii_lowercase();
        if matches!(lower.as_str(), "/c" | "/k") {
            return join_tail_payload(&rest[i + 1..])
                .map(|p| ExtractedShellPayload::Inline(ShellDialect::Cmd, p));
        }
        if (lower.starts_with("/c") || lower.starts_with("/k")) && raw.len() > 2 {
            let head = &raw[2..];
            let payload = if i + 1 < rest.len() {
                let mut joined = head.to_string();
                for tok in &rest[i + 1..] {
                    joined.push(' ');
                    joined.push_str(tok);
                }
                Cow::Owned(joined)
            } else {
                Cow::Borrowed(head)
            };
            return Some(ExtractedShellPayload::Inline(ShellDialect::Cmd, payload));
        }
        if lower.starts_with('/') {
            i += 1;
            continue;
        }
        break;
    }
    None
}

fn extract_powershell_interpreter_payload<'a>(
    rest: &'a [&'a str],
) -> Option<ExtractedShellPayload<'a>> {
    let mut i = 0usize;
    while i < rest.len() {
        let raw = rest[i];
        let lower = raw.to_ascii_lowercase();
        if lower == "--" {
            break;
        }
        let norm_owned: String;
        let norm_flag: &str = if lower.starts_with('-') {
            lower.as_str()
        } else if let Some(after_slash) = lower.strip_prefix('/') {
            if after_slash.is_empty() || after_slash.contains('/') {
                break;
            }
            norm_owned = format!("-{after_slash}");
            norm_owned.as_str()
        } else {
            break;
        };

        if is_ps_flag_prefix(norm_flag, "-file", 2) {
            break;
        }
        if norm_flag == "-ec" || is_ps_flag_prefix(norm_flag, "-encodedcommand", 2) {
            return Some(match rest.get(i + 1) {
                Some(&payload) => match decode_powershell_encoded_command(payload) {
                    Ok(decoded) => {
                        ExtractedShellPayload::Inline(ShellDialect::PowerShell, Cow::Owned(decoded))
                    }
                    Err(reason) => ExtractedShellPayload::UnauditableEncoded(reason),
                },
                None => ExtractedShellPayload::UnauditableEncoded(
                    "missing PowerShell -EncodedCommand payload".to_string(),
                ),
            });
        }
        if is_ps_flag_prefix(norm_flag, "-command", 2) {
            return join_tail_payload(&rest[i + 1..])
                .map(|p| ExtractedShellPayload::Inline(ShellDialect::PowerShell, p));
        }
        let takes_value = norm_flag == "-ep"
            || norm_flag == "-wd"
            || norm_flag == "-if"
            || norm_flag == "-of"
            || norm_flag == "-w"
            || is_ps_flag_prefix(norm_flag, "-executionpolicy", 3)
            || is_ps_flag_prefix(norm_flag, "-workingdirectory", 3)
            || is_ps_flag_prefix(norm_flag, "-inputformat", 3)
            || is_ps_flag_prefix(norm_flag, "-outputformat", 3)
            || is_ps_flag_prefix(norm_flag, "-windowstyle", 3)
            || is_ps_flag_prefix(norm_flag, "-settingsfile", 3)
            || is_ps_flag_prefix(norm_flag, "-configurationname", 3)
            || is_ps_flag_prefix(norm_flag, "-custompipename", 3)
            || is_ps_flag_prefix(norm_flag, "-version", 2);
        if takes_value {
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

/// Extract the single inline script payload passed to a shell interpreter using dialect-accurate
/// CLI option state machines (`sh -c -e`/`bash -c --` -> `Posix`, `cmd /c ...` -> `Cmd`,
/// `pwsh -Command ...`/`powershell /ec <b64>` -> `PowerShell`), stopping option parsing once a
/// payload or `-File`/`--` boundary is reached so downstream arguments are never misclassified.
pub(super) fn extract_shell_interpreter_payload_with_dialect<'a>(
    tokens: &'a [&'a str],
) -> Option<ExtractedShellPayload<'a>> {
    let idx = unwrap_launcher_prefix(tokens);
    let &cmd_tok = tokens.get(idx)?;
    let stem = cmd_stem(cmd_tok);
    let rest = &tokens[idx + 1..];
    match stem.as_str() {
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" => extract_posix_interpreter_payload(rest),
        "cmd" => extract_cmd_interpreter_payload(rest),
        "powershell" | "pwsh" => extract_powershell_interpreter_payload(rest),
        _ => None,
    }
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
/// Enforces destructive command hard-deny, sensitive-path argument hard-deny (composed with `cwd`
/// and canonicalized against `workspace_root`), and recursive auditing when `program` itself is a
/// shell interpreter.
pub(crate) fn check_hard_deny_direct_argv(
    program: &str,
    argv: &[String],
    cwd: Option<&str>,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> Option<(String, String)> {
    let mut tokens: Vec<&str> = Vec::with_capacity(1 + argv.len());
    tokens.push(program);
    tokens.extend(argv.iter().map(String::as_str));
    if let Some(reason) = check_hard_deny_tokens(&tokens) {
        return Some(("hard_deny.shell".to_string(), reason));
    }
    if let Some(hit) =
        check_hard_deny_sensitive_args(&tokens, cwd, extra_deny_paths, workspace_root)
    {
        return Some(hit);
    }
    if let Some(payload) = extract_shell_interpreter_payload_with_dialect(&tokens) {
        match payload {
            ExtractedShellPayload::Inline(dialect, text) => {
                if let Some(hit) = check_hard_deny_shell_payload(
                    text.as_ref(),
                    cwd,
                    extra_deny_paths,
                    workspace_root,
                    Some(dialect),
                    0,
                ) {
                    return Some(hit);
                }
            }
            ExtractedShellPayload::UnauditableEncoded(reason) => {
                return Some((
                    "hard_deny.shell".to_string(),
                    format!("refusing un-auditable encoded shell command: {reason}"),
                ));
            }
        }
    }
    None
}

pub(crate) fn check_hard_deny_shell_command(
    command: &str,
    cwd: Option<&str>,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> Option<(String, String)> {
    check_hard_deny_shell_payload(command, cwd, extra_deny_paths, workspace_root, None, 0)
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
    let lower = tok.to_ascii_lowercase();
    if lower.contains("invoke-restmethod")
        || lower.contains("invoke-webrequest")
        || lower.contains("downloadstring")
        || lower.contains("downloadfile")
        || lower.contains("downloaddata")
    {
        return true;
    }
    lower
        .split(|c: char| {
            matches!(
                c,
                '(' | ')' | '{' | '}' | '$' | ';' | '|' | '&' | ',' | '"' | '\''
            )
        })
        .any(|part| matches!(part, "irm" | "iwr" | "curl" | "wget"))
}

fn check_hard_deny_shell_payload(
    command: &str,
    cwd: Option<&str>,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
    forced_dialect: Option<ShellDialect>,
    depth: u8,
) -> Option<(String, String)> {
    if depth > MAX_INTERPRETER_NESTING_DEPTH {
        return Some((
            "hard_deny.shell".to_string(),
            format!(
                "nested shell interpreter depth exceeds hard-deny audit limit ({MAX_INTERPRETER_NESTING_DEPTH}); refusing un-auditable nested payload"
            ),
        ));
    }
    for target in extract_shell_redirect_targets_with_forced(command, forced_dialect) {
        if let Some(hit) =
            match_sensitive_path_with_workspace(&target, extra_deny_paths, workspace_root)
        {
            return Some(hit);
        }
        if let Some(dir) = cwd {
            let composed = compose_cwd_path(Some(dir), &target);
            if !composed.is_empty() && composed != target {
                if let Some(hit) =
                    match_sensitive_path_with_workspace(&composed, extra_deny_paths, workspace_root)
                {
                    return Some(hit);
                }
            }
        }
    }

    let (segments, substitution_depth_exceeded) =
        split_shell_subcommands_with_dialects_checked(command, forced_dialect);
    if substitution_depth_exceeded {
        return Some((
            "hard_deny.shell".to_string(),
            "shell command-substitution nesting exceeds hard-deny audit limit; refusing un-auditable payload"
                .to_string(),
        ));
    }
    let tokenized: Vec<Vec<String>> = segments
        .iter()
        .map(|(dialect, seg)| tokenize_shell_segment_with_dialect(seg, *dialect))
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
        .any(|(_, stem)| matches!(stem.as_str(), "curl" | "wget") || is_ps_download_head(stem));
    let has_interpreter_sink = seg_heads
        .iter()
        .any(|(_, stem)| is_download_exec_interpreter_sink(stem));
    if has_downloader && has_interpreter_sink {
        return Some((
            "hard_deny.shell".to_string(),
            "piping remote download directly into a shell or script interpreter is blocked by hard-deny policy"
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
        if let Some(hit) =
            check_hard_deny_sensitive_args(&token_refs, cwd, extra_deny_paths, workspace_root)
        {
            return Some(hit);
        }
        if let Some(payload) = extract_shell_interpreter_payload_with_dialect(&token_refs) {
            match payload {
                ExtractedShellPayload::Inline(inner_dialect, text) => {
                    if let Some(hit) = check_hard_deny_shell_payload(
                        text.as_ref(),
                        cwd,
                        extra_deny_paths,
                        workspace_root,
                        Some(inner_dialect),
                        depth + 1,
                    ) {
                        return Some(hit);
                    }
                }
                ExtractedShellPayload::UnauditableEncoded(reason) => {
                    return Some((
                        "hard_deny.shell".to_string(),
                        format!("refusing un-auditable encoded shell command: {reason}"),
                    ));
                }
            }
        }
    }
    None
}

const DOWNLOAD_EXEC_INTERPRETER_SINKS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "fish",
    "pwsh",
    "powershell",
    "iex",
    "invoke-expression",
    "cmd",
    "python",
    "python3",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
];

fn is_download_exec_interpreter_sink(stem: &str) -> bool {
    DOWNLOAD_EXEC_INTERPRETER_SINKS.contains(&stem)
        || stem
            .strip_prefix("python3.")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

/// Unified cross-OS catastrophic recursive-delete target predicate shared by `rm`, `del`/`erase`,
/// `rd`/`rmdir`, and `Remove-Item`/`ri` (blocking `*`, `*.*`, `./*`, `.\*`, `.`, `..`, root
/// drives, and home/system directories while allowing scoped targets like `rm -rf tmp`).
fn is_catastrophic_delete_target(raw_target: &str) -> bool {
    let trimmed = raw_target.trim().trim_matches(['"', '\'']).trim();
    if trimmed.is_empty() {
        return false;
    }
    let norm = trimmed.replace('\\', "/").to_ascii_lowercase();
    let without_trailing_slashes = norm.trim_end_matches('/');
    if without_trailing_slashes.is_empty() || matches!(without_trailing_slashes, "." | ".." | "./.")
    {
        return true;
    }
    if matches!(
        norm.as_str(),
        "*" | "*.*"
            | "./*"
            | "./*.*"
            | "../*"
            | "../*.*"
            | "/."
            | "/*"
            | "~"
            | "~/"
            | "~/*"
            | "$home"
            | "$home/"
            | "$home/*"
            | "${home}"
            | "${home}/"
            | "${home}/*"
            | "%userprofile%"
            | "%userprofile%/"
            | "%userprofile%/*"
            | "$env:userprofile"
            | "$env:userprofile/"
            | "$env:userprofile/*"
            | "/etc"
            | "/etc/*"
    ) {
        return true;
    }
    let bytes = norm.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(&norm[2..], "" | "/" | "/*" | "/*.*" | "/." | ".")
}
