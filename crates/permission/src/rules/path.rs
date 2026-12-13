//! Lexical path normalization, wildcard glob matching, sensitive-path Hard Deny, and
//! path/domain extraction from tool arguments (`path`, `cwd`, `apply_patch`, `url`/`host`).

use serde_json::Value;
use std::path::{Path, PathBuf};

/// Built-in sensitive path fragments denied unconditionally (cannot be bypassed by `AutoApprove`
/// or session rules). Aligned with `elfin-sandbox` sensitive-file guardrails.
pub(crate) const BUILTIN_HARD_DENY_PATH_PATTERNS: &[&str] = &[
    ".env",
    ".env.*",
    "*/.env",
    "*/.env.*",
    ".git",
    ".git/*",
    "*/.git",
    "*/.git/*",
    ".git/hooks",
    ".git/hooks/*",
    "*/.git/hooks/*",
    ".git/config",
    "*/.git/config",
    ".ssh",
    ".ssh/*",
    "*/.ssh",
    "*/.ssh/*",
    ".aws",
    ".aws/*",
    "*/.aws",
    "*/.aws/*",
    ".gnupg",
    ".gnupg/*",
    "*/.gnupg",
    "*/.gnupg/*",
    ".netrc",
    "*/.netrc",
];

/// Execution-triggering build/CI/toolchain basenames excluded from L0 auto-allow edits.
const EXECUTION_TRIGGER_BASENAMES: &[&str] = &[
    "build.rs",
    "makefile",
    "gnumakefile",
    "cargo.toml",
    "package.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "conftest.py",
    "justfile",
    ".justfile",
    "taskfile.yml",
    "taskfile.yaml",
];

/// Execution-triggering build/CI/toolchain path patterns excluded from L0 auto-allow edits.
const EXECUTION_TRIGGER_PATH_PATTERNS: &[&str] = &[
    ".cargo/config",
    "*/.cargo/config",
    ".cargo/config.toml",
    "*/.cargo/config.toml",
    ".github/workflows/*",
    "*/.github/workflows/*",
    ".vscode/tasks.json",
    "*/.vscode/tasks.json",
];

const PATH_LIKE_ARG_KEYS: &[&str] = &[
    "path",
    "cwd",
    "file",
    "filepath",
    "file_path",
    "target",
    "target_path",
    "destination",
    "dest",
    "dst",
    "source",
    "src",
    "source_path",
    "dir",
    "directory",
];

/// Lexically normalize a path string (`\` -> `/`, collapse `//`, `.`, `..`, and strip Windows
/// trailing dots/spaces per component) for deterministic security and glob matching so traversal
/// and Win32 canonicalization tricks like `.git/refs/../config`, `.git//hooks/x`, `.git/config.`,
/// or `.git/hooks./pre-commit` cannot bypass Hard Deny or `path_glob` rules.
pub fn normalize_path_for_match(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped_verbatim = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| trimmed.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| trimmed.to_string());
    let replaced = stripped_verbatim.replace('\\', "/");
    if replaced.is_empty() {
        return String::new();
    }
    let is_abs = replaced.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for raw_seg in replaced.split('/') {
        let seg = raw_seg.trim_end_matches(' ');
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&top) = stack.last() {
                if top != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !is_abs {
                stack.push("..");
            }
            continue;
        }
        let cleaned = seg.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() {
            stack.push(cleaned);
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

pub(crate) fn is_absolute_like_path(raw: &str) -> bool {
    let t = raw.trim();
    if t.starts_with(['/', '\\', '~']) {
        return true;
    }
    let bytes = t.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Compose an optional normalized `cwd` with a relative `raw_path`, returning a normalized path.
pub(crate) fn compose_cwd_path(cwd: Option<&str>, raw_path: &str) -> String {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return cwd.map(normalize_path_for_match).unwrap_or_default();
    }
    if is_absolute_like_path(trimmed) {
        return normalize_path_for_match(trimmed);
    }
    if let Some(dir) = cwd.map(normalize_path_for_match).filter(|s| !s.is_empty()) {
        normalize_path_for_match(&format!("{dir}/{trimmed}"))
    } else {
        normalize_path_for_match(trimmed)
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

fn resolve_path_with_ancestors(candidate: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(candidate) {
        return Some(canon);
    }
    // Handle dangling symlinks (e.g. `a.txt -> .env` before `.env` exists).
    if candidate
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        if let Ok(link_target) = std::fs::read_link(candidate) {
            let resolved_target = if link_target.is_absolute() {
                link_target
            } else if let Some(parent) = candidate.parent() {
                parent.join(link_target)
            } else {
                link_target
            };
            if let Some(canon) = resolve_ancestors_only(&resolved_target) {
                return Some(canon);
            }
            return Some(resolved_target);
        }
    }
    resolve_ancestors_only(candidate)
}

fn resolve_ancestors_only(candidate: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(candidate) {
        return Some(canon);
    }
    let mut pending: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = candidate;
    while let Some(name) = cur.file_name() {
        pending.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut out = canon_parent;
            for seg in pending.into_iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
        cur = parent;
    }
    None
}

fn resolve_canonical_candidates(norm_path: &str, workspace_root: &str) -> Vec<String> {
    let ws_trimmed = workspace_root.trim();
    if ws_trimmed.is_empty() || norm_path.is_empty() {
        return Vec::new();
    }
    let ws_canon = match std::fs::canonicalize(ws_trimmed) {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let candidate = if Path::new(norm_path).is_absolute() {
        PathBuf::from(norm_path)
    } else {
        ws_canon.join(norm_path)
    };
    let Some(resolved) = resolve_path_with_ancestors(&candidate) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(2);
    if let Ok(rel) = resolved.strip_prefix(&ws_canon) {
        let rel_norm = normalize_path_for_match(&rel.to_string_lossy());
        if !rel_norm.is_empty() {
            out.push(rel_norm);
        }
    }
    let full_norm = normalize_path_for_match(&resolved.to_string_lossy());
    if !full_norm.is_empty() && !out.contains(&full_norm) {
        out.push(full_norm);
    }
    out
}

/// Returns `false` if `norm_path` resolves (e.g. via symlink) to a location outside
/// `workspace_root`. Returns `true` when `workspace_root` is unset or unresolvable.
pub(crate) fn canonical_stays_in_workspace(norm_path: &str, workspace_root: Option<&str>) -> bool {
    let Some(ws_trimmed) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(ws_canon) = std::fs::canonicalize(ws_trimmed) else {
        return true;
    };
    let candidate = if Path::new(norm_path).is_absolute() {
        PathBuf::from(norm_path)
    } else {
        ws_canon.join(norm_path)
    };
    match resolve_path_with_ancestors(&candidate) {
        Some(resolved) => resolved.starts_with(&ws_canon),
        None => true,
    }
}

/// Check sensitive-path Hard Deny both lexically and after canonicalizing symlinks/ancestors
/// against `workspace_root` (when configured).
pub(crate) fn match_sensitive_path_with_workspace(
    norm_path: &str,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> Option<(String, String)> {
    if let Some(hit) = match_sensitive_path(norm_path, extra_deny_paths) {
        return Some(hit);
    }
    if let Some(ws) = workspace_root {
        for cand in resolve_canonical_candidates(norm_path, ws) {
            if let Some((rule_id, _)) = match_sensitive_path(&cand, extra_deny_paths) {
                return Some((
                    rule_id,
                    format!(
                        "access to protected path `{norm_path}` (resolved to `{cand}`) is blocked by hard-deny policy"
                    ),
                ));
            }
        }
    }
    None
}

fn is_execution_trigger_path_lexical(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    if EXECUTION_TRIGGER_BASENAMES.contains(&basename) {
        return true;
    }
    EXECUTION_TRIGGER_PATH_PATTERNS
        .iter()
        .any(|pat| wildcard_match(pat, &lower))
}

/// Returns `true` if `norm_path` (or its canonical symlink target inside `workspace_root`) is an
/// execution-triggering build, CI, or toolchain configuration file excluded from L0 auto-allow.
pub(crate) fn is_execution_trigger_path_with_workspace(
    norm_path: &str,
    workspace_root: Option<&str>,
) -> bool {
    if is_execution_trigger_path_lexical(norm_path) {
        return true;
    }
    if let Some(ws) = workspace_root {
        for cand in resolve_canonical_candidates(norm_path, ws) {
            if is_execution_trigger_path_lexical(&cand) {
                return true;
            }
        }
    }
    false
}

/// Extract candidate path argument from tool JSON arguments (`path` or `cwd`).
pub fn extract_target_path(args: &Value) -> Option<String> {
    args.get("path")
        .or_else(|| args.get("cwd"))
        .and_then(Value::as_str)
        .map(normalize_path_for_match)
        .filter(|s| !s.is_empty())
}

/// Extract all candidate target paths from tool JSON arguments (collecting every path-like key
/// such as `path`, `cwd`, `file`, `filepath`, `target`, `destination`, plus for `apply_patch`
/// every `*** Add File:` / `*** Update File:` / `*** Delete File:` / `*** Move to:` target).
pub fn extract_target_paths(tool_name: &str, args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in PATH_LIKE_ARG_KEYS {
        if let Some(raw) = args.get(*key).and_then(Value::as_str) {
            let norm = normalize_path_for_match(raw);
            if !norm.is_empty() && !out.contains(&norm) {
                out.push(norm);
            }
        }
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
                    if !norm.is_empty() && !out.contains(&norm) {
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
