//! Lexical path normalization, wildcard glob matching, sensitive-path Hard Deny, and
//! path/domain extraction from tool arguments (`path`, `cwd`, `apply_patch`, `url`/`host`).

use serde_json::Value;

/// Built-in sensitive path fragments denied unconditionally (cannot be bypassed by `AutoApprove`
/// or session rules). Aligned with `elfin-sandbox` sensitive-file guardrails.
pub(crate) const BUILTIN_HARD_DENY_PATH_PATTERNS: &[&str] = &[
    ".env",
    ".env.*",
    "*/.env",
    "*/.env.*",
    ".git/hooks",
    ".git/hooks/*",
    "*/.git/hooks/*",
    ".git/config",
    "*/.git/config",
    "*/.ssh/*",
    ".ssh/*",
    "*/.aws/*",
    ".aws/*",
    "*/.gnupg/*",
    ".gnupg/*",
    ".netrc",
    "*/.netrc",
];

/// Lexically normalize a path string (`\` -> `/`, collapse `//`, `.`, and `..`) for deterministic
/// security and glob matching so traversal tricks like `.git/refs/../config` or `.git//hooks/x`
/// cannot bypass Hard Deny or `path_glob` rules.
pub fn normalize_path_for_match(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    if replaced.is_empty() {
        return String::new();
    }
    let is_abs = replaced.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if let Some(&top) = stack.last() {
                    if top != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

/// Simple `*` and `?` wildcard matcher (case-sensitive on Unix-style normalized paths).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub(crate) fn match_sensitive_path(
    norm_path: &str,
    extra_deny_paths: &[String],
) -> Option<(String, String)> {
    let lower_path = norm_path.to_ascii_lowercase();
    for pat in BUILTIN_HARD_DENY_PATH_PATTERNS {
        if wildcard_match(pat, &lower_path) {
            return Some((
                "hard_deny.sensitive_path".to_string(),
                format!("access to protected path `{norm_path}` is blocked by hard-deny policy"),
            ));
        }
    }
    for pat in extra_deny_paths {
        let norm_pat = normalize_path_for_match(pat).to_ascii_lowercase();
        if !norm_pat.is_empty() && wildcard_match(&norm_pat, &lower_path) {
            return Some((
                "hard_deny.configured_path".to_string(),
                format!("access to path `{norm_path}` is blocked by configured hard-deny rule"),
            ));
        }
    }
    None
}

/// Extract candidate path argument from tool JSON arguments (`path` or `cwd`).
pub fn extract_target_path(args: &Value) -> Option<String> {
    args.get("path")
        .or_else(|| args.get("cwd"))
        .and_then(Value::as_str)
        .map(normalize_path_for_match)
        .filter(|s| !s.is_empty())
}

/// Extract all candidate target paths from tool JSON arguments (`path`, `cwd`, and for
/// `apply_patch` every `*** Add File:` / `*** Update File:` / `*** Delete File:` target).
pub fn extract_target_paths(tool_name: &str, args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = extract_target_path(args) {
        out.push(p);
    }
    if tool_name == "apply_patch" {
        if let Some(patch) = args.get("patch").and_then(Value::as_str) {
            // Normalize CRLF and bare CR to LF to match `elfin-tools`'s `normalize_lf` parser
            // so a bare `\r` cannot create a parser-differential bypass of Hard Deny / path_glob.
            let norm_patch = patch.replace("\r\n", "\n").replace('\r', "\n");
            for line in norm_patch.split('\n') {
                let raw = line
                    .strip_prefix("*** Add File:")
                    .or_else(|| line.strip_prefix("*** Update File:"))
                    .or_else(|| line.strip_prefix("*** Delete File:"))
                    .or_else(|| line.strip_prefix("*** Move to:"));
                if let Some(p) = raw {
                    let norm = normalize_path_for_match(p);
                    if !norm.is_empty() {
                        out.push(norm);
                    }
                }
            }
        }
    }
    out
}

/// Extract optional target domain/host from network tool arguments (`domain`, `host`, or `url`).
pub fn extract_target_domain(args: &Value) -> Option<String> {
    if let Some(d) = args
        .get("domain")
        .or_else(|| args.get("host"))
        .and_then(Value::as_str)
    {
        let trimmed = d.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(url) = args.get("url").and_then(Value::as_str) {
        let after_scheme = url
            .trim()
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(url.trim());
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = host_port
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !host.is_empty() {
            return Some(host);
        }
    }
    None
}
