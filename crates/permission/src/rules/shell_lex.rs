//! Pure dialect-aware lexical primitives (`Posix`, `Cmd`, `PowerShell`) for shell subcommand
//! splitting, input/output redirection extraction, tokenization, inert-syntax gating, and direct
//! `argv` extraction.

use super::path::normalize_path_for_match;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShellDialect {
    /// POSIX `sh`/`bash`/`zsh`: `'...'` literal, `\` escapes, `$(...)` and `` `...` `` substitute.
    Posix,
    /// Windows `cmd.exe`: `'` is NOT a quote, `\` is NOT an escape, `^` escapes outside `"..."`.
    Cmd,
    /// PowerShell (`pwsh`/`powershell`): `'...'` literal, `\` is NOT an escape, `` ` `` escapes
    /// (not backtick command substitution), `$(...)` substitutes.
    PowerShell,
}

fn active_dialects(command: &str, forced: Option<ShellDialect>) -> Vec<ShellDialect> {
    let mut dialects = Vec::with_capacity(3);
    if let Some(d) = forced {
        dialects.push(d);
    }
    if !dialects.contains(&ShellDialect::Posix) {
        dialects.push(ShellDialect::Posix);
    }
    let lower = command.to_ascii_lowercase();
    let wants_cmd = cfg!(windows)
        || lower.contains("cmd.exe")
        || lower.contains("cmd /c")
        || lower.contains("cmd /k")
        || lower.contains("cmd /d")
        || lower.contains("cmd /s");
    if wants_cmd && !dialects.contains(&ShellDialect::Cmd) {
        dialects.push(ShellDialect::Cmd);
    }
    let wants_pwsh = cfg!(windows)
        || lower.contains("powershell")
        || lower.contains("pwsh")
        || lower.contains("invoke-expression")
        || lower.contains("invoke-restmethod")
        || lower.contains("invoke-webrequest")
        || lower.contains("remove-item");
    if wants_pwsh && !dialects.contains(&ShellDialect::PowerShell) {
        dialects.push(ShellDialect::PowerShell);
    }
    dialects
}

/// Strip at most one literal trailing stderr/stdout fd-duplication token (`2>&1` / `1>&2`).
pub(super) fn strip_trailing_fd_dup(command: &str) -> &str {
    let trimmed = command.trim();
    for suffix in ["2>&1", "1>&2"] {
        if let Some(prefix) = trimmed.strip_suffix(suffix) {
            if prefix.chars().last().is_some_and(|c| c == ' ' || c == '\t') {
                return prefix.trim_end();
            }
        }
    }
    trimmed
}

/// Returns `true` ONLY when `command` is a strictly inert single shell command containing zero
/// shell operators, quotes, escapes, globs, comments, or expansions across POSIX, `cmd.exe`, and
/// PowerShell.
///
/// Used to gate string-mode `Allow command_prefix` rules (and prefix suggestions) so an `Allow`
/// decision never depends on predicting OS shell quoting/escaping semantics.
pub(super) fn is_inert_single_shell_command(command: &str) -> bool {
    let cleaned = strip_trailing_fd_dup(command);
    if cleaned.is_empty() {
        return false;
    }
    let chars: Vec<char> = cleaned.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_control() && ch != '\t' {
            return false;
        }
        if matches!(
            ch,
            '&' | '|'
                | ';'
                | '<'
                | '>'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | '\''
                | '"'
                | '`'
                | '$'
                | '%'
                | '^'
                | '!'
                | '*'
                | '?'
                | '~'
                | '#'
        ) {
            return false;
        }
        if ch == '\\' && chars.get(idx + 1).is_none_or(|next| next.is_whitespace()) {
            return false;
        }
    }
    let Some(first) = cleaned.split_whitespace().next() else {
        return false;
    };
    first != "." && !first.starts_with('@')
}

pub(super) const MAX_SHELL_SUBSTITUTION_DEPTH: usize = 8;

/// Split a shell command into compound sub-command segments on unquoted POSIX shell control
/// operators (`&&`, `||`, `;`, `|`, `&`, `\n`), extracting inline command substitutions.
pub fn split_shell_subcommands(command: &str) -> Vec<String> {
    split_shell_subcommands_with_dialect_bounded(command, ShellDialect::Posix, 0).0
}

/// Dialect-aware shell subcommand splitter that ALSO reports `depth_exceeded = true` when
/// command-substitution nesting exceeds [`MAX_SHELL_SUBSTITUTION_DEPTH`] so security callers
/// fail closed instead of silently truncating un-auditable nested payloads.
pub(super) fn split_shell_subcommands_with_dialects_checked(
    command: &str,
    forced: Option<ShellDialect>,
) -> (Vec<(ShellDialect, String)>, bool) {
    let (groups, depth_exceeded) = split_shell_subcommands_by_dialect_checked(command, forced);
    let mut out = Vec::new();
    for (dialect, segs) in groups {
        for seg in segs {
            if !out.iter().any(|(d, s)| *d == dialect && s == &seg) {
                out.push((dialect, seg));
            }
        }
    }
    (out, depth_exceeded)
}

/// Preserve order and repeated stages for checks that depend on pipeline structure.
pub(super) fn split_shell_subcommands_by_dialect_checked(
    command: &str,
    forced: Option<ShellDialect>,
) -> (Vec<(ShellDialect, Vec<String>)>, bool) {
    let mut groups = Vec::new();
    let mut depth_exceeded = false;
    for dialect in active_dialects(command, forced) {
        let (segments, exceeded) =
            split_shell_subcommands_with_dialect_bounded(command, dialect, 0);
        depth_exceeded |= exceeded;
        groups.push((dialect, segments));
    }
    (groups, depth_exceeded)
}

fn split_shell_subcommands_with_dialect_bounded(
    command: &str,
    dialect: ShellDialect,
    rec_depth: usize,
) -> (Vec<String>, bool) {
    if rec_depth > MAX_SHELL_SUBSTITUTION_DEPTH {
        return (Vec::new(), true);
    }
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut depth_exceeded = false;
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
        match dialect {
            ShellDialect::Posix if ch == '\\' && i + 1 < chars.len() => {
                current.push(ch);
                current.push(chars[i + 1]);
                i += 2;
                continue;
            }
            ShellDialect::Cmd if !in_double && ch == '^' && i + 1 < chars.len() => {
                current.push(ch);
                current.push(chars[i + 1]);
                i += 2;
                continue;
            }
            ShellDialect::PowerShell if ch == '`' && i + 1 < chars.len() => {
                current.push(ch);
                current.push(chars[i + 1]);
                i += 2;
                continue;
            }
            _ => {}
        }
        if ch == '"' {
            in_double = !in_double;
            current.push(ch);
            i += 1;
            continue;
        }
        if dialect != ShellDialect::Cmd && !in_double && ch == '\'' {
            in_single = true;
            current.push(ch);
            i += 1;
            continue;
        }
        if dialect != ShellDialect::Cmd && ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
            let mut paren_depth = 1usize;
            let mut j = i + 2;
            let mut inner = String::new();
            let mut sub_single = false;
            let mut sub_double = false;
            while j < chars.len() && paren_depth > 0 {
                let c = chars[j];
                if sub_single {
                    if c == '\'' {
                        sub_single = false;
                    }
                    inner.push(c);
                    j += 1;
                    continue;
                }
                if (dialect == ShellDialect::Posix && c == '\\' && j + 1 < chars.len())
                    || (dialect == ShellDialect::PowerShell && c == '`' && j + 1 < chars.len())
                {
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
                    paren_depth += 1;
                    inner.push('(');
                } else if !sub_double && c == ')' {
                    paren_depth -= 1;
                    if paren_depth > 0 {
                        inner.push(')');
                    }
                } else {
                    inner.push(c);
                }
                j += 1;
            }
            let (subs, exceeded) =
                split_shell_subcommands_with_dialect_bounded(&inner, dialect, rec_depth + 1);
            depth_exceeded |= exceeded;
            segments.extend(subs);
            current.push(' ');
            i = j;
            continue;
        }
        if dialect == ShellDialect::Posix && ch == '`' {
            let mut j = i + 1;
            let mut inner = String::new();
            while j < chars.len() {
                let c = chars[j];
                if c == '\\' && j + 1 < chars.len() {
                    let next = chars[j + 1];
                    if matches!(next, '`' | '\\' | '$') || (in_double && next == '"') {
                        inner.push(next);
                        j += 2;
                        continue;
                    }
                }
                if c == '`' {
                    break;
                }
                inner.push(c);
                j += 1;
            }
            let (subs, exceeded) = split_shell_subcommands_with_dialect_bounded(
                &inner,
                ShellDialect::Posix,
                rec_depth + 1,
            );
            depth_exceeded |= exceeded;
            segments.extend(subs);
            current.push(' ');
            i = if j < chars.len() { j + 1 } else { j };
            continue;
        }
        if !in_double {
            if ch == '\n' || ch == '\r' || (dialect != ShellDialect::Cmd && ch == ';') {
                push_trimmed(&mut segments, &mut current);
                i += 1;
                continue;
            }
            if (ch == '&' || ch == '|') && i + 1 < chars.len() && chars[i + 1] == ch {
                push_trimmed(&mut segments, &mut current);
                i += 2;
                continue;
            }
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
                let prev = current.chars().last();
                if prev != Some('>') {
                    push_trimmed(&mut segments, &mut current);
                    i += 1;
                    continue;
                }
            }
        }
        current.push(ch);
        i += 1;
    }
    push_trimmed(&mut segments, &mut current);
    (segments, depth_exceeded)
}

fn push_trimmed(out: &mut Vec<String>, buf: &mut String) {
    let trimmed = buf.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    buf.clear();
}

/// Extract unquoted input & output redirection targets (`>`, `>>`, `1>`, `2>`, `&>`, `<`) across
/// active shell dialects so `echo SECRET=1 \>.env`, `echo ^" > .env`, or `cat < .env` cannot
/// bypass sensitive-path Hard Deny.
pub fn extract_shell_redirect_targets(command: &str) -> Vec<String> {
    extract_shell_redirect_targets_with_forced(command, None)
}

pub(super) fn extract_shell_redirect_targets_with_forced(
    command: &str,
    forced: Option<ShellDialect>,
) -> Vec<String> {
    let mut out = Vec::new();
    for dialect in active_dialects(command, forced) {
        for t in extract_shell_redirect_targets_with_dialect(command, dialect) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    // Also inspect every extracted subcommand segment (including `$(...)` and backticks nested
    // inside double quotes such as `echo "$(echo SECRET 1>>.env)"` or `echo "$(cat 0<.env)"`).
    let (segments, _) = split_shell_subcommands_with_dialects_checked(command, forced);
    for (dialect, seg) in segments {
        for t in extract_shell_redirect_targets_with_dialect(&seg, dialect) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

fn extract_shell_redirect_targets_with_dialect(
    command: &str,
    dialect: ShellDialect,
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
        match dialect {
            ShellDialect::Posix if ch == '\\' && i + 1 < chars.len() => {
                i += 2;
                continue;
            }
            ShellDialect::Cmd if !in_double && ch == '^' && i + 1 < chars.len() => {
                i += 2;
                continue;
            }
            ShellDialect::PowerShell if ch == '`' && i + 1 < chars.len() => {
                i += 2;
                continue;
            }
            _ => {}
        }
        if ch == '"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if dialect != ShellDialect::Cmd && !in_double && ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if !in_double && (ch == '>' || ch == '<') {
            let is_input = ch == '<';
            i += 1;
            if is_input && i < chars.len() && chars[i] == '<' {
                while i < chars.len() && chars[i] == '<' {
                    i += 1;
                }
                continue;
            }
            if is_input && i < chars.len() && chars[i] == '>' {
                // POSIX read-write redirection `<>file`
                i += 1;
            } else if !is_input && i < chars.len() && matches!(chars[i], '>' | '|') {
                // Append `>>` or POSIX noclobber `>|`
                i += 1;
            }
            if i < chars.len() && chars[i] == '&' {
                let next = chars.get(i + 1).copied();
                if next.is_some_and(|c| c.is_ascii_digit() || c == '-') {
                    i += 1;
                    while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '-') {
                        i += 1;
                    }
                    continue;
                }
                // Bash/Zsh `>&word` (where `word` does not start with a digit or `-`) redirects
                // stdout+stderr to the file `word`, so advance past `&` and extract the target.
                i += 1;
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
                    } else if (dialect == ShellDialect::Posix && c == '\\' && i + 1 < chars.len())
                        || (dialect == ShellDialect::PowerShell && c == '`' && i + 1 < chars.len())
                    {
                        tok.push(chars[i + 1]);
                        i += 2;
                        continue;
                    } else {
                        tok.push(c);
                    }
                    i += 1;
                    continue;
                }
                match dialect {
                    ShellDialect::Posix if c == '\\' && i + 1 < chars.len() => {
                        tok.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    ShellDialect::Cmd if c == '^' && i + 1 < chars.len() => {
                        tok.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    ShellDialect::PowerShell if c == '`' && i + 1 < chars.len() => {
                        tok.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
                if dialect != ShellDialect::Cmd && c == '\'' {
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

/// Quote-aware tokenization of a single shell subcommand segment using POSIX quoting.
pub(super) fn tokenize_shell_segment(seg: &str) -> Vec<String> {
    tokenize_shell_segment_with_dialect(seg, ShellDialect::Posix)
}

/// Dialect-aware quote/escape tokenization of a single shell subcommand segment (preserving spaces
/// inside quotes and stripping benign fd-duplication tokens such as `2>&1` / `1>&2`).
pub(super) fn tokenize_shell_segment_with_dialect(seg: &str, dialect: ShellDialect) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut had_quotes = false;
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
            if dialect == ShellDialect::Posix
                && ch == '\\'
                && i + 1 < chars.len()
                && matches!(chars[i + 1], '"' | '\\' | '$')
            {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if dialect == ShellDialect::PowerShell && ch == '`' && i + 1 < chars.len() {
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
        match dialect {
            ShellDialect::Posix if ch == '\\' && i + 1 < chars.len() => {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            ShellDialect::Cmd if ch == '^' && i + 1 < chars.len() => {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            ShellDialect::PowerShell if ch == '`' && i + 1 < chars.len() => {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            _ => {}
        }
        if dialect != ShellDialect::Cmd && ch == '\'' {
            had_quotes = true;
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            had_quotes = true;
            in_double = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() || had_quotes {
                tokens.push((std::mem::take(&mut cur), std::mem::take(&mut had_quotes)));
            }
            i += 1;
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.is_empty() || had_quotes {
        tokens.push((cur, had_quotes));
    }
    tokens
        .into_iter()
        .filter(|(t, quoted)| *quoted || !matches!(t.as_str(), "2>&1" | "1>&2" | ">&1" | ">&2"))
        .map(|(token, _)| token)
        .collect()
}

pub(super) struct NormalizedDirectArgv {
    pub(super) program: String,
    pub(super) argv: Vec<String>,
    pub(super) explicit_command: bool,
}

/// Mirror the executor's argv[0] promotion without making implicit commands eligible for Allow.
pub(super) fn extract_effective_direct_argv(
    arguments: &Value,
) -> Option<Result<NormalizedDirectArgv, &'static str>> {
    Some(extract_shell_argv(arguments)?.and_then(|mut argv| {
        let (program, explicit_command) = match arguments.get("command") {
            Some(Value::String(cmd)) if !cmd.trim().is_empty() => (cmd.clone(), true),
            None | Some(Value::Null | Value::String(_)) => {
                let program = if argv.is_empty() {
                    String::new()
                } else {
                    argv.remove(0)
                };
                (program, false)
            }
            Some(_) => return Err("malformed shell command must be a string"),
        };
        Ok(NormalizedDirectArgv {
            program,
            argv,
            explicit_command,
        })
    }))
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
