//! Hard-deny detectors, rule matching, least-privilege rule suggestions, and deterministic
//! canonical JSON hashing for single-use decision token binding.

mod path;
mod readonly;
mod shell;
mod shell_lex;
#[cfg(test)]
mod tests;

pub(crate) use path::all_targets_stay_in_workspace;
pub use path::{
    extract_target_domain, extract_target_path, extract_target_paths, normalize_path_for_match,
    wildcard_match,
};
pub use readonly::{is_safe_readonly_shell_command, is_safe_readonly_shell_command_with_workspace};
pub use shell_lex::{extract_shell_redirect_targets, split_shell_subcommands};

use elfin_ir::{
    path_glob_match, PermissionRule, PermissionRuleEffect, PermissionScope, ToolAnnotations,
};
use path::{
    compose_cwd_path, extract_apply_patch_bodies, is_absolute_like_path,
    is_execution_trigger_path_lexical, is_execution_trigger_path_with_workspace,
    match_sensitive_path_with_workspace,
};
use serde_json::Value;
use shell::{
    check_hard_deny_direct_argv, check_hard_deny_shell_command,
    extract_shell_interpreter_payload_with_dialect, matches_command_prefix_tokens,
    ExtractedShellPayload, MAX_INTERPRETER_NESTING_DEPTH,
};
use shell_lex::{
    extract_shell_argv, is_inert_single_shell_command,
    split_shell_subcommands_with_dialects_checked, strip_trailing_fd_dup, tokenize_shell_segment,
    tokenize_shell_segment_with_dialect, ShellDialect,
};

/// Check non-bypassable Hard Deny rules (sensitive paths + destructive/privilege-escalating shell
/// commands + shell input/output redirections + sensitive-path shell args).
/// Returns `Some((rule_id, reason))` if hard-denied.
pub fn check_hard_deny(
    tool_name: &str,
    arguments: &Value,
    extra_deny_paths: &[String],
) -> Option<(String, String)> {
    check_hard_deny_with_workspace(tool_name, arguments, extra_deny_paths, None)
}

/// Workspace-aware Hard Deny check that additionally composes `cwd` with relative path/shell
/// targets and canonicalizes symlinks against `workspace_root` when configured.
pub fn check_hard_deny_with_workspace(
    tool_name: &str,
    arguments: &Value,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> Option<(String, String)> {
    let cwd_norm = arguments
        .get("cwd")
        .and_then(Value::as_str)
        .map(normalize_path_for_match)
        .filter(|s| !s.is_empty());

    // `skill` resource paths live strictly inside `skills@1`'s single-skill confined namespace
    // (never resolved relative to `workspace_root`, where an untrusted repo symlink like
    // `references -> /etc` would otherwise cause false workspace Hard-Deny on user/extra skills).
    if tool_name != "skill" {
        for norm_path in extract_target_paths(tool_name, arguments) {
            if let Some(hit) =
                match_sensitive_path_with_workspace(&norm_path, extra_deny_paths, workspace_root)
            {
                return Some(hit);
            }
            if let Some(ref dir) = cwd_norm {
                if norm_path != *dir && !is_absolute_like_path(&norm_path) {
                    let composed = compose_cwd_path(Some(dir), &norm_path);
                    if !composed.is_empty() && composed != norm_path {
                        if let Some(hit) = match_sensitive_path_with_workspace(
                            &composed,
                            extra_deny_paths,
                            workspace_root,
                        ) {
                            return Some(hit);
                        }
                    }
                }
            }
        }
    }

    if matches!(tool_name, "shell" | "proc_start") {
        match extract_shell_argv(arguments) {
            Some(Err(msg)) => {
                return Some(("hard_deny.malformed_argv".to_string(), msg.to_string()));
            }
            Some(Ok(argv)) => {
                if let Some(program) = arguments.get("command").and_then(Value::as_str) {
                    if let Some(hit) = check_hard_deny_direct_argv(
                        program,
                        &argv,
                        cwd_norm.as_deref(),
                        extra_deny_paths,
                        workspace_root,
                    ) {
                        return Some(hit);
                    }
                }
            }
            None => {
                if let Some(cmd) = arguments.get("command").and_then(Value::as_str) {
                    if let Some(hit) = check_hard_deny_shell_command(
                        cmd,
                        cwd_norm.as_deref(),
                        extra_deny_paths,
                        workspace_root,
                    ) {
                        return Some(hit);
                    }
                }
            }
        }
    }

    None
}

/// Returns `true` if a tool invocation is a non-destructive builtin workspace file edit eligible
/// for auto-approval under [`elfin_ir::PermissionMode::Auto`] / [`elfin_ir::PermissionMode::AcceptEdits`].
///
/// Excludes execution-triggering build/CI/toolchain configuration files (`build.rs`, `Makefile`,
/// `Cargo.toml`, `.cargo/config*`, `package.json`, `pyproject.toml`, `setup.py`, `conftest.py`,
/// `.github/workflows/*`, `.vscode/tasks.json`, `justfile`, `Taskfile.yml`, etc.) as well as
/// `apply_patch` deletions (`*** Delete File:`) and moves (`*** Move to:`).
pub fn is_workspace_edit_only(
    tool_name: &str,
    arguments: &Value,
    annotations: &ToolAnnotations,
) -> bool {
    is_workspace_edit_only_with_workspace(tool_name, arguments, annotations, None)
}

/// Workspace-aware variant of [`is_workspace_edit_only`] that also checks canonical symlink
/// targets against execution-triggering build/CI/toolchain paths.
pub fn is_workspace_edit_only_with_workspace(
    tool_name: &str,
    arguments: &Value,
    annotations: &ToolAnnotations,
    workspace_root: Option<&str>,
) -> bool {
    // Strictly fail-closed: only verified builtin tools (never `source: None` or MCP tools)
    // qualify for automatic workspace edit approval.
    if annotations.open_world || annotations.source.as_deref() != Some("builtin") {
        return false;
    }
    if !all_targets_stay_in_workspace(tool_name, arguments, workspace_root) {
        return false;
    }
    let targets = extract_target_paths(tool_name, arguments);
    if targets.is_empty()
        || targets
            .iter()
            .any(|t| is_execution_trigger_path_with_workspace(t, workspace_root))
    {
        return false;
    }
    match tool_name {
        "edit_file" | "write_file" => !annotations.destructive,
        "apply_patch" => {
            let bodies = extract_apply_patch_bodies(arguments);
            // Fail closed on missing patch OR ambiguous dual `patch` + `input` keys.
            if bodies.len() != 1 {
                return false;
            }
            let norm = bodies[0].replace("\r\n", "\n").replace('\r', "\n");
            !norm.split('\n').any(|line| {
                line.starts_with("*** Delete File:") || line.starts_with("*** Move to:")
            })
        }
        _ => false,
    }
}

/// Deterministic L0 fast-path check for benign built-in `web_search` queries in `Auto` mode.
///
/// Allows short, single-line, secret-free natural-language queries at L0 (0ms, 0 LLM tokens) while
/// failing closed to the L1 LLM classifier on anything resembling credentials, high-entropy tokens,
/// local file paths, multiline snippets, or non-builtin tools (`web_fetch` always escalates).
pub fn is_safe_auto_web_search(
    tool_name: &str,
    arguments: &Value,
    annotations: &ToolAnnotations,
) -> bool {
    if tool_name != "web_search"
        || annotations.destructive
        || !matches!(annotations.source.as_deref(), Some("web" | "builtin"))
    {
        return false;
    }
    let Some(query) = arguments
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|q| !q.is_empty())
    else {
        return false;
    };
    if query.chars().count() > 200 || query.contains(['\n', '\r', '\0']) {
        return false;
    }
    if elfin_ir::redact_secrets_in_text(query) != query {
        return false;
    }
    let lower = query.to_ascii_lowercase();
    const EXFIL_MARKERS: &[&str] = &[
        ":\\",
        "/users/",
        "/home/",
        "/etc/",
        ".env",
        "id_rsa",
        "begin private key",
        "bearer ",
        "password=",
        "secret=",
        "api_key=",
        "token=",
    ];
    if EXFIL_MARKERS.iter().any(|m| lower.contains(m)) {
        return false;
    }
    for tok in query.split_whitespace() {
        let trimmed = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if trimmed.len() >= 32
            && trimmed.bytes().any(|b| b.is_ascii_alphabetic())
            && trimmed.bytes().any(|b| b.is_ascii_digit())
            && !trimmed.starts_with("http")
        {
            return false;
        }
    }
    for key in ["allowed_domains", "blocked_domains"] {
        if let Some(arr) = arguments.get(key).and_then(Value::as_array) {
            for item in arr {
                let Some(s) = item.as_str() else {
                    return false;
                };
                if elfin_ir::redact_secrets_in_text(s) != s {
                    return false;
                }
            }
        }
    }
    true
}

fn short_scope_hash(scope: &str) -> u32 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    hash_bytes(scope.as_bytes(), &mut h);
    (h as u32) ^ ((h >> 32) as u32)
}

fn suggest_prefix_from_tokens(first: &str, second: Option<&str>) -> String {
    match second {
        Some(sec)
            if matches!(
                first,
                "cargo"
                    | "git"
                    | "npm"
                    | "pnpm"
                    | "yarn"
                    | "pytest"
                    | "python"
                    | "python3"
                    | "go"
                    | "dotnet"
                    | "docker"
            ) && !sec.starts_with('-') =>
        {
            format!("{first} {sec}")
        }
        _ => first.to_string(),
    }
}

/// Generate least-privilege `Session`-scoped rule suggestions for interactive `approval@1` UIs.
pub fn suggest_least_privilege_rules(
    tool_name: &str,
    arguments: &Value,
    annotations: &ToolAnnotations,
) -> Vec<PermissionRule> {
    let mut out = Vec::new();
    if matches!(tool_name, "shell" | "proc_start") {
        let prefix_opt = match extract_shell_argv(arguments) {
            Some(Err(_)) => None,
            Some(Ok(argv)) => arguments
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(|first| suggest_prefix_from_tokens(first, argv.first().map(String::as_str))),
            None => arguments
                .get("command")
                .and_then(Value::as_str)
                .and_then(|cmd| {
                    if is_inert_single_shell_command(cmd) {
                        let cleaned = strip_trailing_fd_dup(cmd);
                        let mut parts = cleaned.split_whitespace();
                        parts
                            .next()
                            .map(|first| suggest_prefix_from_tokens(first, parts.next()))
                    } else {
                        None
                    }
                }),
        };
        if let Some(prefix) = prefix_opt {
            let scope_tag = short_scope_hash(&prefix);
            out.push(PermissionRule {
                id: format!("suggest.{tool_name}.prefix.{scope_tag:08x}"),
                effect: PermissionRuleEffect::Allow,
                scope: PermissionScope::Session,
                tool_pattern: tool_name.to_string(),
                path_glob: None,
                command_prefix: Some(prefix),
                source_pattern: None,
                domain_glob: None,
                reason: Some("allow matching command prefix for this session".to_string()),
            });
        }
        return out;
    }

    let targets = extract_target_paths(tool_name, arguments);
    if !targets.is_empty() {
        if all_targets_stay_in_workspace(tool_name, arguments, None) {
            if let Some(glob) = least_privilege_path_scope(tool_name, &targets) {
                let scope_tag = short_scope_hash(&glob);
                out.push(PermissionRule {
                    id: format!("suggest.{tool_name}.path.{scope_tag:08x}"),
                    effect: PermissionRuleEffect::Allow,
                    scope: PermissionScope::Session,
                    tool_pattern: tool_name.to_string(),
                    path_glob: Some(glob),
                    command_prefix: None,
                    source_pattern: annotations.source.clone(),
                    domain_glob: None,
                    reason: Some(
                        "allow matching workspace path scope for this session".to_string(),
                    ),
                });
            }
        }
    } else if let Some(src) = annotations.source.as_deref() {
        if src.starts_with("mcp:") {
            let domain = extract_target_domain(arguments);
            let scope_key = format!("{src}:{}", domain.as_deref().unwrap_or("*"));
            let scope_tag = short_scope_hash(&scope_key);
            out.push(PermissionRule {
                id: format!("suggest.{tool_name}.mcp.{scope_tag:08x}"),
                effect: PermissionRuleEffect::Allow,
                scope: PermissionScope::Session,
                tool_pattern: tool_name.to_string(),
                path_glob: None,
                command_prefix: None,
                source_pattern: Some(src.to_string()),
                domain_glob: domain,
                reason: Some(format!("allow `{tool_name}` from `{src}` for this session")),
            });
        } else if src == "web" || annotations.open_world {
            let domain = if src == "web" && tool_name == "web_fetch" {
                let Some(origin) = path::web_origin(arguments) else {
                    return out;
                };
                Some(origin)
            } else {
                extract_target_domain(arguments)
            };
            let scope_key = format!("{src}:{tool_name}:{}", domain.as_deref().unwrap_or("*"));
            let scope_tag = short_scope_hash(&scope_key);
            let (id_suffix, reason) = match domain.as_deref() {
                Some(host) => (
                    format!("domain.{scope_tag:08x}"),
                    format!("allow `{tool_name}` to `{host}` for this session"),
                ),
                None => (
                    format!("tool.{scope_tag:08x}"),
                    format!("allow `{tool_name}` for this session"),
                ),
            };
            out.push(PermissionRule {
                id: format!("suggest.{tool_name}.{id_suffix}"),
                effect: PermissionRuleEffect::Allow,
                scope: PermissionScope::Session,
                tool_pattern: tool_name.to_string(),
                path_glob: None,
                command_prefix: None,
                source_pattern: Some(src.to_string()),
                domain_glob: domain,
                reason: Some(reason),
            });
        }
    }
    out
}

fn least_privilege_path_scope(tool_name: &str, targets: &[String]) -> Option<String> {
    if targets.len() == 1 {
        return Some(targets[0].clone());
    }
    if tool_name == "delete_file" || targets.iter().any(|t| is_execution_trigger_path_lexical(t)) {
        return None;
    }
    let glob = common_directory_glob(targets)?;
    if targets.iter().all(|t| path_glob_match(&glob, t)) {
        Some(glob)
    } else {
        None
    }
}

fn common_directory_glob(paths: &[String]) -> Option<String> {
    let dirs: Vec<Vec<&str>> = paths
        .iter()
        .map(|p| {
            let mut segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
            if !segs.is_empty() {
                segs.pop();
            }
            segs
        })
        .collect();
    let first = dirs.first()?;
    let mut common_len = first.len();
    for d in &dirs[1..] {
        common_len = common_len.min(d.len()).min(
            first
                .iter()
                .zip(d.iter())
                .take_while(|(a, b)| a == b)
                .count(),
        );
    }
    if common_len == 0 {
        None
    } else {
        Some(format!("{}/*", first[..common_len].join("/")))
    }
}

/// Returns `true` if `rule` matches `(tool_name, arguments)` without tool-annotation context.
pub fn rule_matches(rule: &PermissionRule, tool_name: &str, arguments: &Value) -> bool {
    rule_matches_with_context(rule, tool_name, arguments, &ToolAnnotations::default())
}

/// Returns `true` if `rule` matches `(tool_name, arguments, annotations)`.
pub fn rule_matches_with_context(
    rule: &PermissionRule,
    tool_name: &str,
    arguments: &Value,
    annotations: &ToolAnnotations,
) -> bool {
    rule_matches_with_workspace(rule, tool_name, arguments, annotations, None)
}

/// Workspace-aware variant of [`rule_matches_with_context`] that also verifies `Allow`
/// `path_glob` targets canonically remain inside `workspace_root` when configured.
pub fn rule_matches_with_workspace(
    rule: &PermissionRule,
    tool_name: &str,
    arguments: &Value,
    annotations: &ToolAnnotations,
    workspace_root: Option<&str>,
) -> bool {
    if !wildcard_match(&rule.tool_pattern, tool_name) {
        return false;
    }
    if let Some(src_pat) = rule.source_pattern.as_deref() {
        let Some(actual_src) = annotations.source.as_deref() else {
            return false;
        };
        if !wildcard_match(src_pat, actual_src) {
            return false;
        }
    }
    if let Some(dom_glob) = rule.domain_glob.as_deref() {
        if dom_glob.contains("://") {
            if path::web_origin(arguments).as_deref() != Some(dom_glob) {
                return false;
            }
        } else {
            let Some(actual_dom) = extract_target_domain(arguments) else {
                return false;
            };
            if !wildcard_match(&dom_glob.to_ascii_lowercase(), &actual_dom) {
                return false;
            }
        }
    }
    if let Some(glob) = rule.path_glob.as_deref() {
        let targets = extract_target_paths(tool_name, arguments);
        if targets.is_empty() {
            return false;
        }
        if rule.effect == PermissionRuleEffect::Allow {
            if !all_targets_stay_in_workspace(tool_name, arguments, workspace_root)
                || !targets.iter().all(|target| path_glob_match(glob, target))
            {
                return false;
            }
        } else if !targets.iter().any(|target| path_glob_match(glob, target)) {
            return false;
        }
    }
    if let Some(prefix) = rule.command_prefix.as_deref() {
        let want_owned = tokenize_shell_segment(prefix);
        let want: Vec<&str> = want_owned.iter().map(String::as_str).collect();
        if want.is_empty() {
            return false;
        }
        let is_allow = rule.effect == PermissionRuleEffect::Allow;
        if is_allow
            && arguments
                .get("env")
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
        {
            return false;
        }
        match extract_shell_argv(arguments) {
            Some(Err(_)) => return false,
            Some(Ok(argv)) => {
                let Some(program) = arguments.get("command").and_then(Value::as_str) else {
                    return false;
                };
                let mut tokens: Vec<&str> = Vec::with_capacity(1 + argv.len());
                tokens.push(program.trim());
                tokens.extend(argv.iter().map(String::as_str));
                if matches_command_prefix_tokens(&tokens, &want, !is_allow) {
                    return true;
                }
                if !is_allow {
                    if let Some(payload) = extract_shell_interpreter_payload_with_dialect(&tokens) {
                        match payload {
                            ExtractedShellPayload::Inline(dialect, text) => {
                                if shell_payload_matches_prefix_any(
                                    text.as_ref(),
                                    &want,
                                    Some(dialect),
                                    0,
                                    true,
                                ) {
                                    return true;
                                }
                            }
                            ExtractedShellPayload::UnauditableEncoded(_) => {
                                return true;
                            }
                        }
                    }
                }
                return false;
            }
            None => {}
        }
        let Some(cmd) = arguments.get("command").and_then(Value::as_str) else {
            return false;
        };
        let matched = if is_allow {
            if !is_inert_single_shell_command(cmd) {
                false
            } else {
                let cleaned = strip_trailing_fd_dup(cmd);
                let refs: Vec<&str> = cleaned.split_whitespace().collect();
                matches_command_prefix_tokens(&refs, &want, false)
            }
        } else {
            shell_payload_matches_prefix_any(cmd, &want, None, 0, true)
        };
        if !matched {
            return false;
        }
    }
    true
}

fn shell_payload_matches_prefix_any(
    command: &str,
    want: &[&str],
    forced_dialect: Option<ShellDialect>,
    depth: u8,
    fail_closed_on_depth: bool,
) -> bool {
    if depth > MAX_INTERPRETER_NESTING_DEPTH {
        return fail_closed_on_depth;
    }
    let (segments, depth_exceeded) =
        split_shell_subcommands_with_dialects_checked(command, forced_dialect);
    if depth_exceeded {
        return fail_closed_on_depth;
    }
    for (dialect, seg) in segments {
        let toks = tokenize_shell_segment_with_dialect(&seg, dialect);
        let refs: Vec<&str> = toks.iter().map(String::as_str).collect();
        if matches_command_prefix_tokens(&refs, want, true) {
            return true;
        }
        if let Some(payload) = extract_shell_interpreter_payload_with_dialect(&refs) {
            match payload {
                ExtractedShellPayload::Inline(inner_dialect, text) => {
                    if shell_payload_matches_prefix_any(
                        text.as_ref(),
                        want,
                        Some(inner_dialect),
                        depth + 1,
                        fail_closed_on_depth,
                    ) {
                        return true;
                    }
                }
                ExtractedShellPayload::UnauditableEncoded(_) => {
                    if fail_closed_on_depth {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Deterministic FNV-1a 64-bit hash over canonical key-sorted JSON `Value` for binding single-use
/// decision tokens to exact `(session_id, tool_name, arguments)`.
pub fn hash_canonical_json(value: &Value) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    hash_json_inner(value, &mut h);
    h
}

fn hash_bytes(bytes: &[u8], h: &mut u64) {
    for &b in bytes {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn hash_json_inner(value: &Value, h: &mut u64) {
    match value {
        Value::Null => hash_bytes(b"N", h),
        Value::Bool(true) => hash_bytes(b"T", h),
        Value::Bool(false) => hash_bytes(b"F", h),
        Value::Number(n) => {
            hash_bytes(b"#", h);
            hash_bytes(n.to_string().as_bytes(), h);
            hash_bytes(b";", h);
        }
        Value::String(s) => {
            hash_bytes(b"S", h);
            hash_bytes(&(s.len() as u64).to_le_bytes(), h);
            hash_bytes(s.as_bytes(), h);
        }
        Value::Array(arr) => {
            hash_bytes(b"[", h);
            hash_bytes(&(arr.len() as u64).to_le_bytes(), h);
            for item in arr {
                hash_json_inner(item, h);
            }
            hash_bytes(b"]", h);
        }
        Value::Object(map) => {
            hash_bytes(b"{", h);
            hash_bytes(&(map.len() as u64).to_le_bytes(), h);
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by_key(|(k, _)| *k);
            for (k, v) in entries {
                hash_bytes(&(k.len() as u64).to_le_bytes(), h);
                hash_bytes(k.as_bytes(), h);
                hash_json_inner(v, h);
            }
            hash_bytes(b"}", h);
        }
    }
}
