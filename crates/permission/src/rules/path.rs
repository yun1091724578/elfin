//! Lexical path normalization, wildcard glob matching, sensitive-path Hard Deny, and
//! path/domain extraction from tool arguments (`path`, `cwd`, `apply_patch`, `url`/`host`).
//!
//! Lexical normalization, sensitive-path matching, and wildcard matching delegate directly to
//! Tier-0 `elfin_ir::path_policy` (SSOT).

pub use elfin_ir::{normalize_lexical_path as normalize_path_for_match, wildcard_match};

pub(crate) use elfin_ir::is_absolute_or_home_like_path as is_absolute_like_path;
use elfin_ir::{SensitivePathMatchKind, SensitivePathPolicy};
use serde_json::Value;
use std::path::{Path, PathBuf};

struct ExecutionTriggerCategory {
    _category: &'static str,
    patterns: &'static [&'static str],
}

/// Categorized L0-exclusion catalog of execution-triggering build, CI/CD, hooks, environment,
/// and editor/toolchain configuration files excluded from L0 auto-allow edits.
const EXECUTION_TRIGGER_FILES: &[ExecutionTriggerCategory] = &[
    ExecutionTriggerCategory {
        _category: "build_and_toolchain",
        patterns: &[
            "build.rs",
            "makefile",
            "gnumakefile",
            "cargo.toml",
            ".cargo/config",
            ".cargo/config.toml",
            "package.json",
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "conftest.py",
            "justfile",
            ".justfile",
            "taskfile.yml",
            "taskfile.yaml",
        ],
    },
    ExecutionTriggerCategory {
        _category: "ci_cd",
        patterns: &[
            ".github/workflows/*",
            ".gitlab-ci.yml",
            "jenkinsfile",
            ".circleci/*",
            "azure-pipelines.*",
            ".travis.yml",
        ],
    },
    ExecutionTriggerCategory {
        _category: "hooks_and_env",
        patterns: &[
            ".husky/*",
            ".pre-commit-config.yaml",
            ".envrc",
            ".npmrc",
            ".vscode/tasks.json",
            ".vscode/settings.json",
        ],
    },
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

fn resolve_canonical_candidates(norm_path: &str, workspace_root: &str) -> Vec<String> {
    let ws_trimmed = workspace_root.trim();
    if ws_trimmed.is_empty() || norm_path.is_empty() {
        return Vec::new();
    }
    let ws_canon = match std::fs::canonicalize(ws_trimmed) {
        Ok(p) => elfin_fs::strip_verbatim_prefix(&p),
        Err(_) => return Vec::new(),
    };
    let candidate = if Path::new(norm_path).is_absolute() {
        PathBuf::from(norm_path)
    } else {
        ws_canon.join(norm_path)
    };
    let Some(resolved) =
        elfin_fs::resolve_path_with_ancestors(&candidate, elfin_fs::DEFAULT_MAX_SYMLINK_HOPS)
    else {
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
    let ws = Path::new(ws_trimmed);
    if std::fs::canonicalize(ws).is_err() {
        return false;
    }
    elfin_fs::canonical_stays_within_root(ws, Path::new(norm_path))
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

fn matches_root_or_nested_pattern(pattern: &str, lower_path: &str) -> bool {
    if wildcard_match(pattern, lower_path) {
        return true;
    }
    for (idx, b) in lower_path.bytes().enumerate() {
        if b == b'/' && wildcard_match(pattern, &lower_path[idx + 1..]) {
            return true;
        }
    }
    false
}

pub(crate) fn is_execution_trigger_path_lexical(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    EXECUTION_TRIGGER_FILES.iter().any(|cat| {
        cat.patterns
            .iter()
            .any(|pat| matches_root_or_nested_pattern(pat, &lower))
    })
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

/// Extract all candidate `apply_patch` body strings (`patch` and its serde alias `input`).
/// Inspecting BOTH keys prevents parser-differential bypasses of Hard Deny and `path_glob` rules
/// while matching `ApplyPatchArgs` (`#[serde(alias = "input")] patch: String`) in `elfin-tools`.
pub(crate) fn extract_apply_patch_bodies(args: &Value) -> Vec<&str> {
    let mut out = Vec::new();
    for key in ["patch", "input"] {
        if let Some(body) = args.get(key).and_then(Value::as_str) {
            out.push(body);
        }
    }
    out
}

/// Extract raw (pre-normalization) candidate target paths from tool JSON arguments so boundary
/// checks can reject absolute, home-tilde, drive-relative, and verbatim/UNC paths before lexical
/// normalization strips prefixes.
pub(crate) fn extract_raw_target_paths(tool_name: &str, args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in PATH_LIKE_ARG_KEYS {
        if let Some(raw) = args.get(*key).and_then(Value::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !out.iter().any(|s| s == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    if tool_name == "apply_patch" {
        for patch in extract_apply_patch_bodies(args) {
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
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !out.iter().any(|s| s == trimmed) {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Extract all candidate target paths from tool JSON arguments (collecting every path-like key
/// such as `path`, `cwd`, `file`, `filepath`, `target`, `destination`, plus for `apply_patch`
/// every `*** Add File:` / `*** Update File:` / `*** Delete File:` / `*** Move to:` target).
pub fn extract_target_paths(tool_name: &str, args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for raw in extract_raw_target_paths(tool_name, args) {
        let norm = normalize_path_for_match(&raw);
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Returns `true` only when the tool invocation has at least one target path and EVERY raw and
/// normalized target path is strictly workspace-relative (not absolute, home-tilde, drive-relative,
/// UNC/verbatim, or `..`-escaping) and canonically stays within `workspace_root` (when set).
pub(crate) fn all_targets_stay_in_workspace(
    tool_name: &str,
    args: &Value,
    workspace_root: Option<&str>,
) -> bool {
    let raw_targets = extract_raw_target_paths(tool_name, args);
    if raw_targets.is_empty()
        || raw_targets
            .iter()
            .any(|raw| elfin_ir::is_absolute_or_home_like_path(raw))
    {
        return false;
    }
    let targets = extract_target_paths(tool_name, args);
    !targets.is_empty()
        && targets.iter().all(|t| {
            !elfin_ir::is_absolute_or_home_like_path(t)
                && !t.split('/').any(|s| s == "..")
                && canonical_stays_in_workspace(t, workspace_root)
        })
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
