//! Lexical path normalization, wildcard glob matching, sensitive-path Hard Deny, and
//! path/domain extraction from tool arguments (`path`, `cwd`, `apply_patch`, `url`/`host`).
//!
//! Lexical normalization, sensitive-path matching, and wildcard matching delegate directly to
//! Tier-0 `elfin_ir::path_policy` (SSOT).

pub use elfin_ir::{normalize_lexical_path as normalize_path_for_match, wildcard_match};

use elfin_ir::{SensitivePathMatchKind, SensitivePathPolicy};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Maximum symlink hops followed when resolving dangling/non-existent paths (prevents both
/// 1-hop dangling symlink bypasses and infinite symlink loops).
const MAX_SYMLINK_HOPS: usize = 8;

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

pub(crate) fn match_sensitive_path(
    norm_path: &str,
    extra_deny_paths: &[String],
) -> Option<(String, String)> {
    let hit = if extra_deny_paths.is_empty() {
        SensitivePathPolicy::builtin().check_path(norm_path)
    } else {
        SensitivePathPolicy::with_extra_deny_paths(extra_deny_paths.to_vec()).check_path(norm_path)
    }?;
    match hit.kind {
        SensitivePathMatchKind::Builtin => Some((
            "hard_deny.sensitive_path".to_string(),
            format!("access to protected path `{norm_path}` is blocked by hard-deny policy"),
        )),
        SensitivePathMatchKind::ExtraDeny => Some((
            "hard_deny.configured_path".to_string(),
            format!("access to path `{norm_path}` is blocked by configured hard-deny rule"),
        )),
    }
}

enum AncestorStep {
    Canonical(PathBuf),
    Symlink {
        link_path: PathBuf,
        tail: Vec<std::ffi::OsString>,
    },
    ResolvedWithTail(PathBuf),
}

fn inspect_ancestors(candidate: &Path) -> Option<AncestorStep> {
    if let Ok(canon) = std::fs::canonicalize(candidate) {
        return Some(AncestorStep::Canonical(canon));
    }
    if candidate
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Some(AncestorStep::Symlink {
            link_path: candidate.to_path_buf(),
            tail: Vec::new(),
        });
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
            return Some(AncestorStep::ResolvedWithTail(out));
        }
        if parent
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            pending.reverse();
            return Some(AncestorStep::Symlink {
                link_path: parent.to_path_buf(),
                tail: pending,
            });
        }
        cur = parent;
    }
    None
}

fn resolve_path_with_ancestors(candidate: &Path) -> Option<PathBuf> {
    let mut current = candidate.to_path_buf();
    let mut hops = 0usize;
    loop {
        match inspect_ancestors(&current)? {
            AncestorStep::Canonical(canon) => return Some(canon),
            AncestorStep::ResolvedWithTail(resolved) => {
                if resolved
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    if hops >= MAX_SYMLINK_HOPS {
                        return None;
                    }
                    hops += 1;
                    let link_target = std::fs::read_link(&resolved).ok()?;
                    current = if link_target.is_absolute() {
                        link_target
                    } else if let Some(parent) = resolved.parent() {
                        parent.join(link_target)
                    } else {
                        link_target
                    };
                    continue;
                }
                return Some(resolved);
            }
            AncestorStep::Symlink { link_path, tail } => {
                if hops >= MAX_SYMLINK_HOPS {
                    return None;
                }
                hops += 1;
                let link_target = std::fs::read_link(&link_path).ok()?;
                let mut next = if link_target.is_absolute() {
                    link_target
                } else if let Some(parent) = link_path.parent() {
                    parent.join(link_target)
                } else {
                    link_target
                };
                for seg in tail {
                    next.push(seg);
                }
                current = next;
            }
        }
    }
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
/// `workspace_root` OR cannot be canonicalized (strictly fail-closed when `workspace_root` is set).
/// Returns `true` only when `workspace_root` is unset or `norm_path` resolves inside `workspace_root`.
pub(crate) fn canonical_stays_in_workspace(norm_path: &str, workspace_root: Option<&str>) -> bool {
    let Some(ws_trimmed) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(ws_canon) = std::fs::canonicalize(ws_trimmed) else {
        return false;
    };
    let candidate = if Path::new(norm_path).is_absolute() {
        PathBuf::from(norm_path)
    } else {
        ws_canon.join(norm_path)
    };
    match resolve_path_with_ancestors(&candidate) {
        Some(resolved) => resolved.starts_with(&ws_canon),
        None => false,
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
