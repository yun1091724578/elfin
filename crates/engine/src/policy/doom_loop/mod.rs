//! Class-level trailing-window doom-loop detection for tool governance:
//! - Period-1..6 repeating exact call cycles (`A, A, A -> A`, `A, B, A, B -> A`, ...);
//! - Repeated failed non-read-only mutations on the same file path without intervening progress;
//! - Repeated identical head+tail normalized tool-error signatures scoped to matching
//!   `(tool_name, normalized_command_or_target)` and reset by any intervening successful
//!   non-read-only call;
//! - Sliding-window interleaved schema/argument validation errors (identified strictly via
//!   Tier-0 `ToolResultMessage::is_invalid_arguments_error`, never unanchored stdout scans).
//!
//! Tier-2 `elfin-engine` relies strictly on `ToolSpec.read_only` metadata and generic argument
//! shapes (never hardcoding Tier-1 tool names) and ignores prior `[TOOL_DENIED]` errors so
//! doom-loop / permission denials never cause permanent lockouts.

use elfin_ir::{canonical_json_string, CheckObservation, ContentBlock, Message, UserContent};
use serde_json::Value;
use std::collections::BTreeSet;

pub const TOOL_DENIED_PREFIX: &str = "[TOOL_DENIED]";
const DOOM_LOOP_WINDOW: usize = 36;
const SCHEMA_ERROR_WINDOW: usize = 16;
const DOOM_LOOP_MAX_PERIOD: usize = 6;
/// Bounded divisor for consecutive identical read-only calls whose prior observations are
/// `CheckObservation::Pending` (e.g. waiting on a live background build/test): allows up to 8
/// polls before hitting the default 3-call doom-loop cap on the 9th call.
const PENDING_POLL_STREAK_DIVISOR: u32 = 3;
const ERR_SIG_HEAD_BYTES: usize = 128;
const ERR_SIG_TAIL_BYTES: usize = 384;

struct PriorToolCall {
    name: String,
    canonical_args: String,
    arg_keys: std::collections::BTreeSet<String>,
    read_only: bool,
    paths: BTreeSet<String>,
    error_scope: Option<String>,
    succeeded: bool,
    is_error: bool,
    is_policy_denied: bool,
    is_pending: bool,
    is_schema_error: bool,
    offending_present_field: Option<String>,
    missing_required_field: Option<String>,
    error_signature: Option<String>,
}

fn extract_arg_keys(args: &Value) -> std::collections::BTreeSet<String> {
    args.as_object()
        .map(|obj| obj.keys().map(|k| k.to_ascii_lowercase()).collect())
        .unwrap_or_default()
}

fn extract_marked_backtick_field(lower: &str, markers: &[&str]) -> Option<String> {
    for marker in markers {
        if let Some(idx) = lower.find(marker) {
            let after = &lower[idx + marker.len()..];
            if let Some(end) = after.find('`') {
                let field = after[..end].trim();
                if !field.is_empty() && field.len() <= 64 {
                    return Some(field.to_string());
                }
            }
        }
    }
    None
}

fn extract_schema_error_info(
    tr: &elfin_ir::ToolResultMessage,
) -> (bool, Option<String>, Option<String>) {
    if !tr.is_invalid_arguments_error() || is_policy_denial_result(tr) {
        return (false, None, None);
    }
    let mut lower = String::new();
    for item in &tr.content {
        if let UserContent::Text { text } = item {
            if !lower.is_empty() {
                lower.push(' ');
            }
            lower.push_str(&text.to_ascii_lowercase());
            if lower.len() >= 1024 {
                break;
            }
        }
    }
    let offending_present =
        extract_marked_backtick_field(&lower, &["unknown field `", "duplicate json key `"]);
    let missing_required = extract_marked_backtick_field(
        &lower,
        &["missing field `", "missing required field `", "requires `"],
    );
    (true, offending_present, missing_required)
}

pub(super) fn is_policy_denial_result(tr: &elfin_ir::ToolResultMessage) -> bool {
    tr.is_error
        && tr.content.iter().any(|item| {
            matches!(
                item,
                UserContent::Text { text } if text.trim_start().starts_with(TOOL_DENIED_PREFIX)
            )
        })
}

pub(super) fn extract_target_path(args: &Value) -> Option<String> {
    let obj = args.as_object()?;
    for key in ["path", "file_path", "target_file", "filename"] {
        if let Some(raw) = obj.get(key).and_then(Value::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let normalized = trimmed.replace('\\', "/");
                let cleaned = normalized.trim_start_matches("./");
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn file_targets(
    args: &Value,
    read_only: bool,
    result: Option<&elfin_ir::ToolResultMessage>,
) -> BTreeSet<String> {
    let normalize = |raw: &str| {
        raw.trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_owned()
    };
    if read_only {
        if let Some(tr) = result.filter(|r| !r.file_reads.is_empty()) {
            return tr
                .file_reads
                .iter()
                .filter_map(|receipt| match receipt {
                    elfin_ir::FileReadReceipt::Stamp(fp) => Some(normalize(&fp.path)),
                    elfin_ir::FileReadReceipt::Deleted { .. } => None,
                })
                .collect();
        }
        // Legacy file reads have no receipts. Search/list arguments describe a
        // scope, not evidence that a specific file was read.
        if [
            "query",
            "glob",
            "paths",
            "pattern",
            "regex",
            "test_symbols",
            "recursive",
            "max_results",
            "depth",
        ]
        .iter()
        .any(|key| args.get(key).is_some())
        {
            return BTreeSet::new();
        }
    } else if let Ok(body) =
        elfin_ir::select_apply_patch_body(args["patch"].as_str(), args["input"].as_str())
    {
        let paths = elfin_ir::extract_apply_patch_header_paths(body);
        if !paths.is_empty() {
            return paths.iter().map(|p| normalize(p)).collect();
        }
    }
    extract_target_path(args)
        .into_iter()
        .filter(|path| !path.is_empty() && path != "." && !path.ends_with('/'))
        .collect()
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !k.as_bytes()[0].is_ascii_digit()
}

fn normalize_command_exe(raw: &str) -> String {
    let stripped = raw.trim_matches(|c| matches!(c, '"' | '\''));
    let base = stripped
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(stripped)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

pub(super) fn normalize_command_target(cmd: &str, argv: Option<&[Value]>) -> Option<String> {
    let mut tokens: Vec<String> = Vec::new();
    for part in cmd.split_whitespace() {
        tokens.push(part.trim_matches(|c| matches!(c, '"' | '\'')).to_string());
    }
    if let Some(arr) = argv {
        for v in arr {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    tokens.push(t.to_string());
                }
            }
        }
    }
    if tokens.is_empty() {
        return None;
    }
    // Skip leading `KEY=VAL` env assignments and `cd <dir> &&` / `;` prefixes so
    // `cd repo && git status` scopes to `git status`.
    let mut start = 0usize;
    while start < tokens.len() && is_env_assignment(&tokens[start]) {
        start += 1;
    }
    if tokens
        .get(start)
        .is_some_and(|t| t.eq_ignore_ascii_case("cd"))
    {
        if let Some(sep_idx) = tokens[start..]
            .iter()
            .position(|t| matches!(t.as_str(), "&&" | ";"))
        {
            start += sep_idx + 1;
            while start < tokens.len() && is_env_assignment(&tokens[start]) {
                start += 1;
            }
        }
    }
    let slice = tokens.get(start..)?;
    let exe = normalize_command_exe(slice.first()?);
    if exe.is_empty() {
        return None;
    }
    let mut scope = exe;
    let mut idx = 1usize;
    while idx < slice.len() {
        let tok = slice[idx].as_str();
        if matches!(tok, "&&" | "||" | ";" | "|") {
            break;
        }
        if tok == "-m" {
            if let Some(module) = slice.get(idx + 1) {
                if !module.is_empty() && !matches!(module.as_str(), "&&" | "||" | ";" | "|") {
                    scope.push_str(" -m ");
                    scope.push_str(&module.to_ascii_lowercase());
                }
            }
            break;
        }
        if tok.starts_with('-') {
            idx += 1;
            continue;
        }
        let sub = tok.to_ascii_lowercase();
        scope.push(' ');
        scope.push_str(&sub);
        if matches!(sub.as_str(), "run" | "exec" | "x") {
            idx += 1;
            while idx < slice.len() && slice[idx].starts_with('-') {
                idx += 1;
            }
            if let Some(next_tok) = slice.get(idx) {
                if !matches!(next_tok.as_str(), "&&" | "||" | ";" | "|") {
                    scope.push(' ');
                    scope.push_str(&next_tok.to_ascii_lowercase());
                }
            }
        }
        break;
    }
    Some(format!("cmd:{scope}"))
}

fn extract_error_scope(args: &Value) -> Option<String> {
    let obj = args.as_object()?;
    for key in ["command", "cmd"] {
        if let Some(cmd) = obj.get(key).and_then(Value::as_str) {
            let argv = obj.get("argv").and_then(Value::as_array).map(Vec::as_slice);
            if let Some(scope) = normalize_command_target(cmd, argv) {
                return Some(scope);
            }
        }
    }
    if let Some(path) = extract_target_path(args) {
        return Some(format!("path:{path}"));
    }
    for key in ["url", "uri", "target"] {
        if let Some(raw) = obj.get(key).and_then(Value::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(format!("target:{}", trimmed.to_ascii_lowercase()));
            }
        }
    }
    None
}

/// Normalize a tool error message into a stable signature for loop detection:
/// extracts head (128B) + tail (384B) so identical test-runner boilerplate headers never collide
/// across distinct tail failures, lowercases, collapses whitespace, and replaces hex addresses and
/// digit runs (line numbers, PIDs, timestamps, byte counts) with `#`. Ignores policy denials.
pub(super) fn normalize_tool_error_signature(tr: &elfin_ir::ToolResultMessage) -> Option<String> {
    if !tr.is_error || is_policy_denial_result(tr) {
        return None;
    }
    let mut full = String::new();
    for item in &tr.content {
        if let UserContent::Text { text } = item {
            if !full.is_empty() {
                full.push(' ');
            }
            full.push_str(text);
        }
    }
    let sampled: std::borrow::Cow<'_, str> = if full.len()
        <= ERR_SIG_HEAD_BYTES + ERR_SIG_TAIL_BYTES
    {
        std::borrow::Cow::Borrowed(full.as_str())
    } else {
        let head_end = crate::config::floor_char_boundary(&full, ERR_SIG_HEAD_BYTES);
        let tail_start =
            crate::config::ceil_char_boundary(&full, full.len().saturating_sub(ERR_SIG_TAIL_BYTES))
                .max(head_end);
        std::borrow::Cow::Owned(format!("{} | {}", &full[..head_end], &full[tail_start..]))
    };
    let mut norm = String::with_capacity(sampled.len());
    let mut chars = sampled.chars().peekable();
    let mut prev_space = true;
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            if !prev_space {
                norm.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = false;
        if c == '0' && matches!(chars.peek(), Some('x' | 'X')) {
            let _ = chars.next();
            while matches!(chars.peek(), Some(h) if h.is_ascii_hexdigit()) {
                let _ = chars.next();
            }
            if !norm.ends_with('#') {
                norm.push('#');
            }
            continue;
        }
        if c.is_ascii_digit() {
            while matches!(chars.peek(), Some(d) if d.is_ascii_digit()) {
                let _ = chars.next();
            }
            if !norm.ends_with('#') {
                norm.push('#');
            }
            continue;
        }
        for lc in c.to_lowercase() {
            norm.push(lc);
        }
    }
    let trimmed = norm.trim();
    if trimmed.len() < 4 {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Class-level trailing-window doom-loop detector over the last `DOOM_LOOP_WINDOW` tool calls
/// since the most recent real non-synthetic user message.
///
/// Defaults unknown tools to `read_only = false`; prefer [`count_consecutive_identical_calls_with_meta`]
/// when `ToolSpec.read_only` metadata is available.
pub fn count_consecutive_identical_calls(
    history: &[Message],
    current_call_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> u32 {
    count_consecutive_identical_calls_with_meta(
        history,
        current_call_id,
        tool_name,
        arguments,
        |_| false,
    )
}

/// Metadata-aware doom-loop detector parameterized by `is_read_only(tool_name)` from `ToolSpec`
/// so Tier-2 `elfin-engine` never hardcodes Tier-1 tool names.
pub fn count_consecutive_identical_calls_with_meta<F>(
    history: &[Message],
    current_call_id: &str,
    tool_name: &str,
    arguments: &Value,
    is_read_only: F,
) -> u32
where
    F: Fn(&str) -> bool,
{
    if history.is_empty() {
        return 0;
    }
    let target = (tool_name.to_string(), canonical_json_string(arguments));
    let current_arg_keys = extract_arg_keys(arguments);
    let current_read_only = is_read_only(tool_name);
    let target_paths = file_targets(arguments, current_read_only, None);
    let target_error_scope = extract_error_scope(arguments);

    let mut current_pos: Option<(usize, usize)> = None;
    let mut tool_results: std::collections::HashMap<&str, &elfin_ir::ToolResultMessage> =
        std::collections::HashMap::new();
    for (m_idx, msg) in history.iter().enumerate().rev() {
        match msg {
            Message::User {
                synthetic: false, ..
            } => break,
            Message::ToolResult(tr) => {
                tool_results.entry(tr.tool_call_id.as_str()).or_insert(tr);
            }
            Message::Assistant(asst) if current_pos.is_none() => {
                for (b_idx, block) in asst.content.iter().enumerate().rev() {
                    if let ContentBlock::ToolCall {
                        id,
                        incomplete: false,
                        ..
                    } = block
                    {
                        if id == current_call_id {
                            current_pos = Some((m_idx, b_idx));
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut rev_prior: Vec<PriorToolCall> = Vec::with_capacity(DOOM_LOOP_WINDOW);
    let start_msg = current_pos
        .map(|(m, _)| m)
        .unwrap_or_else(|| history.len().saturating_sub(1));
    for m_idx in (0..=start_msg).rev() {
        match &history[m_idx] {
            Message::User {
                synthetic: false, ..
            } => break,
            Message::Assistant(asst) => {
                let max_block = match current_pos {
                    Some((cm, cb)) if cm == m_idx => cb,
                    _ => asst.content.len(),
                };
                for block in asst.content[..max_block].iter().rev() {
                    if let ContentBlock::ToolCall {
                        id,
                        name,
                        arguments: args,
                        incomplete: false,
                        ..
                    } = block
                    {
                        let tr = tool_results.get(id.as_str()).copied();
                        let read_only = is_read_only(name);
                        let is_policy_denied = tr.is_some_and(is_policy_denial_result);
                        let succeeded = tr.is_some_and(|r| !r.is_error);
                        let is_error = tr.is_some_and(|r| r.is_error && !is_policy_denied);
                        let is_pending = tr.is_some_and(|r| {
                            !r.is_error && r.check == Some(CheckObservation::Pending)
                        });
                        let (is_schema_error, offending_present_field, missing_required_field) =
                            tr.map_or((false, None, None), extract_schema_error_info);
                        rev_prior.push(PriorToolCall {
                            name: name.clone(),
                            canonical_args: canonical_json_string(args),
                            arg_keys: extract_arg_keys(args),
                            read_only,
                            paths: file_targets(args, read_only, tr),
                            error_scope: extract_error_scope(args),
                            succeeded,
                            is_error,
                            is_policy_denied,
                            is_pending,
                            is_schema_error,
                            offending_present_field,
                            missing_required_field,
                            error_signature: tr.and_then(normalize_tool_error_signature),
                        });
                        if rev_prior.len() >= DOOM_LOOP_WINDOW {
                            break;
                        }
                    }
                }
                if rev_prior.len() >= DOOM_LOOP_WINDOW {
                    break;
                }
            }
            _ => {}
        }
    }

    // (a) Period-1..6 repeating exact call cycles.
    let mut streak_cycle = 0u32;
    let max_period = DOOM_LOOP_MAX_PERIOD.min(rev_prior.len());
    for period in 1..=max_period {
        let anchor = &rev_prior[period - 1];
        if anchor.name != target.0 || anchor.canonical_args != target.1 {
            continue;
        }
        let mut repeats = 0u32;
        let mut all_readonly_pending = period == 1 && current_read_only;
        let mut offset = 0usize;
        while offset + period <= rev_prior.len() {
            let matches_pattern = (0..period).all(|j| {
                rev_prior[offset + j].name == rev_prior[j].name
                    && rev_prior[offset + j].canonical_args == rev_prior[j].canonical_args
            });
            if matches_pattern {
                if all_readonly_pending && !rev_prior[offset].is_pending {
                    all_readonly_pending = false;
                }
                repeats = repeats.saturating_add(1);
                offset += period;
            } else {
                break;
            }
        }
        let effective_repeats = if all_readonly_pending && repeats > 0 {
            repeats / PENDING_POLL_STREAK_DIVISOR
        } else {
            repeats
        };
        streak_cycle = streak_cycle.max(effective_repeats);
    }

    // (b) Repeated failed non-read-only mutations on the same file path without intervening
    // successful non-read-only progress. Normal TDD (`edit [OK] -> test [FAIL] -> edit [OK]`)
    // breaks immediately on the last succeeding edit and never triggers file churn.
    let mut streak_file_churn = 0u32;
    let mut reread = BTreeSet::new();
    let mut repeated = false;
    if !current_read_only && !target_paths.is_empty() {
        for prior in &rev_prior {
            if prior.is_policy_denied || prior.is_schema_error {
                continue;
            }
            if prior.read_only {
                if prior.succeeded && !prior.is_pending && streak_file_churn == 0 {
                    reread.extend(prior.paths.intersection(&target_paths).cloned());
                }
                continue;
            }
            if prior.succeeded {
                break;
            }
            if prior.is_error && !prior.paths.is_disjoint(&target_paths) {
                streak_file_churn += 1;
                repeated |= prior.canonical_args == target.1;
            }
        }
    }

    // (c) Repeated identical head+tail normalized tool-error signatures scoped to matching
    // `(tool_name, normalized_command_or_target)`, reset by any intervening successful
    // non-read-only tool call and ignoring prior policy denials.
    let mut streak_error_sig = 0u32;
    let mut expected_sig: Option<&str> = None;
    for prior in &rev_prior {
        if prior.is_policy_denied || prior.is_schema_error {
            continue;
        }
        if !prior.read_only && prior.succeeded {
            break;
        }
        if !prior.succeeded && !prior.is_error {
            // Skip unresolved in-flight prior siblings from the same parallel batch so later
            // siblings cannot bypass an active error-signature doom-loop block.
            continue;
        }
        if prior.name != tool_name
            || prior.error_scope != target_error_scope
            || (!current_read_only && !target_paths.is_empty() && prior.paths != target_paths)
        {
            continue;
        }
        match (&expected_sig, prior.error_signature.as_deref()) {
            (None, Some(sig)) => {
                expected_sig = Some(sig);
                streak_error_sig = 1;
            }
            (Some(exp), Some(sig)) if *exp == sig => {
                streak_error_sig = streak_error_sig.saturating_add(1);
            }
            _ => break,
        }
    }

    // Discount only an informed, new edit. The raw failure ceiling stays
    // independent of configured thresholds and exact-cycle/schema counters.
    if (1..6).contains(&streak_file_churn) && !repeated && reread == target_paths {
        streak_file_churn /= 2;
        streak_error_sig /= 2;
    }

    // (d) Sliding-window interleaved schema/argument error governance over the last
    // `SCHEMA_ERROR_WINDOW` tool calls: NOT reset by intervening successful calls, because a
    // model repeating the same bad parameter shape (e.g. an unknown field or omitted required
    // key) interleaved with valid calls would otherwise never trip detector (c). Clean fixed
    // calls that remove the offending key or supply the missing key score 0 immediately.
    let mut schema_counts: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    for prior in rev_prior.iter().take(SCHEMA_ERROR_WINDOW) {
        if prior.is_policy_denied || !prior.is_error || !prior.is_schema_error {
            continue;
        }
        if prior.name != tool_name {
            continue;
        }
        let Some(sig) = prior.error_signature.as_deref() else {
            continue;
        };
        let matches_current_mistake = if let Some(ref bad_key) = prior.offending_present_field {
            current_arg_keys.contains(bad_key) || (arguments.is_null() && prior.arg_keys.is_empty())
        } else if let Some(ref missing_key) = prior.missing_required_field {
            !current_arg_keys.contains(missing_key)
        } else {
            !current_arg_keys.is_empty() && prior.arg_keys == current_arg_keys
        };
        if matches_current_mistake {
            let entry = schema_counts.entry(sig).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
    let streak_schema_interleaved = schema_counts.into_values().max().unwrap_or(0);

    streak_cycle
        .max(streak_file_churn)
        .max(streak_error_sig)
        .max(streak_schema_interleaved)
}

#[cfg(test)]
mod tests;
