//! Narrow download exceptions. Passing a gate leaves all other shell checks in force.

use super::shell_lex::ShellDialect;

pub(super) struct ShellCommandSegment<'a> {
    pub(super) raw_head: &'a str,
    pub(super) head_stem: String,
    pub(super) launcher_unwrapped: bool,
    pub(super) args: &'a [&'a str],
}

const OS_SHELL_EXEC_SINKS: &[&str] = &[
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
];
const SCRIPT_RUNTIME_SINKS: &[&str] = &["node", "deno", "bun", "ruby", "perl", "php"];
const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "irm",
    "iwr",
    "invoke-restmethod",
    "invoke-webrequest",
];
const DENY_MSG: &str = "piping remote download directly into a shell or script interpreter is blocked by hard-deny policy";

impl ShellCommandSegment<'_> {
    fn is_bare(&self) -> bool {
        !self.launcher_unwrapped && is_bare_executable_name(self.raw_head)
    }

    fn is_downloader(&self) -> bool {
        DOWNLOADERS.contains(&self.head_stem.as_str())
    }

    fn is_runtime(&self) -> bool {
        is_python(&self.head_stem) || SCRIPT_RUNTIME_SINKS.contains(&self.head_stem.as_str())
    }
}

fn is_bare_executable_name(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with('.')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(super) fn check_download_to_interpreter_hard_deny(
    raw_command: &str,
    dialect: ShellDialect,
    segments: &[ShellCommandSegment<'_>],
    has_file_redirects: bool,
    has_env_overrides: bool,
) -> Option<String> {
    if !segments.iter().any(ShellCommandSegment::is_downloader) {
        return None;
    }
    if segments
        .iter()
        .any(|seg| OS_SHELL_EXEC_SINKS.contains(&seg.head_stem.as_str()))
    {
        return Some(DENY_MSG.to_string());
    }
    if !segments.iter().any(ShellCommandSegment::is_runtime) {
        return None;
    }
    if has_file_redirects
        || has_env_overrides
        || raw_command.contains(['`', '\n', '\r', '\0'])
        || ["$(", "<(", ">("].iter().any(|s| raw_command.contains(s))
        || segments
            .iter()
            .any(|seg| seg.is_runtime() && !seg.is_bare())
    {
        return Some(DENY_MSG.to_string());
    }

    let Some(exact_pipe) = is_exact_two_stage_pipe(raw_command, dialect) else {
        return Some(DENY_MSG.to_string());
    };
    if segments.len() == 2
        && exact_pipe
        && validate_positive_curl_segment(&segments[0], dialect, false)
        && is_pure_python_json_tool_segment(&segments[1], dialect)
    {
        return None;
    }
    if segments
        .iter()
        .filter(|seg| seg.is_downloader())
        .all(|seg| validate_positive_curl_segment(seg, dialect, true))
    {
        return None;
    }
    Some(DENY_MSG.to_string())
}

/// Incomplete quoting, escaping or shell redirects invalidate both exceptions.
fn is_exact_two_stage_pipe(command: &str, dialect: ShellDialect) -> Option<bool> {
    let mut single = false;
    let mut double = false;
    let mut pipes = 0;
    let mut compound = false;
    let mut chars = command.chars();
    while let Some(ch) = chars.next() {
        if single {
            single = ch != '\'';
        } else if (dialect == ShellDialect::Posix && ch == '\\')
            || (dialect == ShellDialect::Cmd && ch == '^' && !double)
            || (dialect == ShellDialect::PowerShell && ch == '`')
        {
            chars.next()?;
        } else if ch == '"' {
            double = !double;
        } else if !double {
            match ch {
                '\'' if dialect != ShellDialect::Cmd => single = true,
                '<' | '>' => return None,
                '|' => pipes += 1,
                ';' | '&' | '\n' | '\r' => compound = true,
                _ => {}
            }
        }
    }
    (!single && !double).then_some(pipes == 1 && !compound)
}

fn is_python(stem: &str) -> bool {
    matches!(stem, "python" | "python3") || stem.strip_prefix("python3.").is_some_and(ascii_digits)
}

fn ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_pure_python_json_tool_segment(seg: &ShellCommandSegment<'_>, dialect: ShellDialect) -> bool {
    if !seg.is_bare()
        || !is_python(&seg.head_stem)
        || (dialect == ShellDialect::Cmd && seg.args.iter().any(|s| s.contains(['%', '!'])))
    {
        return false;
    }
    let mut args = seg.args.iter().copied();
    loop {
        let Some(tok) = args.next() else { return false };
        if tok == "-m" {
            break;
        }
        if !tok.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty() && flags.chars().all(|ch| "BEIOPSsuqv".contains(ch))
        }) {
            return false;
        }
    }
    if args.next() != Some("json.tool") {
        return false;
    }
    while let Some(arg) = args.next() {
        match arg {
            "--sort-keys" | "--no-ensure-ascii" | "--json-lines" | "--tab" | "--no-indent"
            | "--compact" | "-h" | "--help" | "-" => {}
            "--indent" if args.next().is_some_and(ascii_digits) => {}
            _ if arg.strip_prefix("--indent=").is_some_and(ascii_digits) => {}
            _ => return false,
        }
    }
    true
}

fn is_valid_http_url(raw: &str, dialect: ShellDialect, require_loopback: bool) -> bool {
    let url = if dialect == ShellDialect::Cmd {
        raw.strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .unwrap_or(raw)
    } else {
        raw
    };
    if url.chars().any(|ch| {
        ch.is_whitespace()
            || ch.is_control()
            || matches!(ch, '"' | '\'' | '\\' | '$' | '`' | '{' | '}')
    }) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let (authority, suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if authority.is_empty()
        || authority.contains(['@', '%'])
        || (dialect == ShellDialect::Cmd && suffix.contains('%'))
    {
        return false;
    }
    if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((host, tail)) = ipv6.split_once(']') else {
            return false;
        };
        return (if require_loopback {
            host == "::1"
        } else {
            host.parse::<std::net::Ipv6Addr>().is_ok()
        }) && (tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port));
    }
    let host = match authority.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return false,
        None => authority,
    };
    !host.is_empty()
        && !host.contains(['[', ']'])
        && (!require_loopback || host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1")
}

fn valid_port(port: &str) -> bool {
    port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|n| n != 0)
}

fn validate_positive_curl_segment(
    seg: &ShellCommandSegment<'_>,
    dialect: ShellDialect,
    require_loopback: bool,
) -> bool {
    if seg.head_stem != "curl"
        || !seg.is_bare()
        || seg.args.iter().any(|arg| {
            *arg == ":"
                || arg.contains(['$', '`', '\0', '\n', '\r'])
                || (dialect == ShellDialect::Cmd
                    && (arg.contains('!') || arg.matches('%').count() >= 2))
        })
    {
        return false;
    }
    let mut args = seg.args.iter().copied();
    let mut url_count = 0;
    let mut end_of_flags = false;
    while let Some(arg) = args.next() {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            continue;
        }
        if end_of_flags || !arg.starts_with('-') {
            if !is_valid_http_url(arg, dialect, require_loopback) {
                return false;
            }
            url_count += 1;
            continue;
        }
        if arg.starts_with("--") {
            if matches!(
                arg,
                "--silent"
                    | "--show-error"
                    | "--fail"
                    | "--fail-with-body"
                    | "--include"
                    | "--head"
                    | "--verbose"
                    | "--insecure"
                    | "--globoff"
                    | "--get"
                    | "--no-buffer"
                    | "--ipv4"
                    | "--ipv6"
                    | "--http1.1"
                    | "--http2"
                    | "--compressed"
                    | "--disable"
            ) {
                continue;
            }
            let (flag, value) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (arg, args.next()),
            };
            let Some(value) = value else { return false };
            match flag {
                "--url" if is_valid_http_url(value, dialect, require_loopback) => url_count += 1,
                "--output" if matches!(value, "-" | "/dev/null") => {}
                "--request" | "--header" | "--data" | "--data-raw" | "--data-binary"
                | "--data-urlencode" | "--data-ascii" | "--json" | "--write-out" | "--user"
                | "--user-agent" | "--cookie" | "--max-time" | "--connect-timeout" | "--retry"
                | "--retry-delay" | "--retry-max-time" => {}
                _ => return false,
            }
            continue;
        }
        if arg == "-" {
            return false;
        }
        for (idx, ch) in arg.char_indices().skip(1) {
            match ch {
                's' | 'S' | 'f' | 'i' | 'I' | 'v' | 'k' | 'g' | 'G' | 'N' | '4' | '6' | 'q' => {}
                'X' | 'H' | 'd' | 'w' | 'u' | 'A' | 'b' | 'm' | 'o' => {
                    let rest = &arg[idx + ch.len_utf8()..];
                    let Some(value) = (if rest.is_empty() {
                        args.next()
                    } else {
                        Some(rest)
                    }) else {
                        return false;
                    };
                    if ch == 'o' && !matches!(value, "-" | "/dev/null") {
                        return false;
                    }
                    break;
                }
                _ => return false,
            }
        }
    }
    if require_loopback {
        url_count >= 1
    } else {
        url_count == 1
    }
}
