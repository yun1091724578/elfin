//! Class-level trailing-window doom-loop detection for tool governance:
//! - Period-1..6 repeating exact call cycles (`A, A, A -> A`, `A, B, A, B -> A`, ...);
//! - Repeated failed non-read-only mutations on the same file path without intervening progress;
//! - Repeated identical head+tail normalized tool-error signatures scoped to matching
//!   `(tool_name, normalized_command_or_target)` and reset by any intervening successful
//!   non-read-only call.
//!
//! Tier-2 `elfin-engine` relies strictly on `ToolSpec.read_only` metadata and generic argument
//! shapes (never hardcoding Tier-1 tool names) and ignores prior `[TOOL_DENIED]` errors so
//! doom-loop / permission denials never cause permanent lockouts.

use elfin_ir::{canonical_json_string, CheckObservation, ContentBlock, Message, UserContent};
use serde_json::Value;

pub const TOOL_DENIED_PREFIX: &str = "[TOOL_DENIED]";
const DOOM_LOOP_WINDOW: usize = 36;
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
    read_only: bool,
    target_path: Option<String>,
    error_scope: Option<String>,
    succeeded: bool,
    is_error: bool,
    is_policy_denied: bool,
    is_pending: bool,
    error_signature: Option<String>,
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
    let current_read_only = is_read_only(tool_name);
    let target_file_path = (!current_read_only)
        .then(|| extract_target_path(arguments))
        .flatten();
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
                        rev_prior.push(PriorToolCall {
                            name: name.clone(),
                            canonical_args: canonical_json_string(args),
                            read_only,
                            target_path: (!read_only).then(|| extract_target_path(args)).flatten(),
                            error_scope: extract_error_scope(args),
                            succeeded,
                            is_error,
                            is_policy_denied,
                            is_pending,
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
    if let Some(ref target_path) = target_file_path {
        for prior in &rev_prior {
            if prior.is_policy_denied || prior.read_only {
                continue;
            }
            match prior.target_path.as_deref() {
                Some(path) if path == target_path.as_str() => {
                    if prior.is_error {
                        streak_file_churn = streak_file_churn.saturating_add(1);
                    } else if prior.succeeded {
                        break;
                    }
                }
                _ => {
                    if prior.succeeded {
                        // Any intervening successful non-read-only action indicates real progress.
                        break;
                    }
                }
            }
        }
    }

    // (c) Repeated identical head+tail normalized tool-error signatures scoped to matching
    // `(tool_name, normalized_command_or_target)`, reset by any intervening successful
    // non-read-only tool call and ignoring prior policy denials.
    let mut streak_error_sig = 0u32;
    let mut expected_sig: Option<&str> = None;
    for prior in &rev_prior {
        if prior.is_policy_denied {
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
        if prior.name != tool_name || prior.error_scope != target_error_scope {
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

    streak_cycle.max(streak_file_churn).max(streak_error_sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{Api, AssistantMessage, StopReason, Usage};
    use serde_json::json;

    fn tool_asst(calls: &[(&str, &str, Value)]) -> Message {
        Message::Assistant(AssistantMessage {
            content: calls
                .iter()
                .map(|(id, name, args)| ContentBlock::ToolCall {
                    id: (*id).to_string(),
                    name: (*name).to_string(),
                    arguments: args.clone(),
                    raw_arguments: args.to_string(),
                    parse_error: None,
                    incomplete: false,
                })
                .collect(),
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    fn tool_err(call_id: &str, name: &str, text: &str) -> Message {
        Message::ToolResult(elfin_ir::ToolResultMessage::new(
            call_id.to_string(),
            name.to_string(),
            vec![UserContent::text(text)],
            true,
            2,
        ))
    }

    fn tool_ok(call_id: &str, name: &str, text: &str) -> Message {
        Message::ToolResult(elfin_ir::ToolResultMessage::new(
            call_id.to_string(),
            name.to_string(),
            vec![UserContent::text(text)],
            false,
            2,
        ))
    }

    #[test]
    fn canonical_json_and_consecutive_identical_call_streak() {
        let history = vec![
            Message::user_text("go"),
            tool_asst(&[("c1", "read_file", json!({ "b": 2, "a": 1 }))]),
            tool_asst(&[("c2", "read_file", json!({ "a": 1, "b": 2 }))]),
            tool_asst(&[("c3", "read_file", json!({ "a": 1, "b": 2 }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(
                &history,
                "c3",
                "read_file",
                &json!({ "b": 2, "a": 1 })
            ),
            2
        );
        assert_eq!(
            count_consecutive_identical_calls(
                &history,
                "c2",
                "read_file",
                &json!({ "a": 1, "b": 2 })
            ),
            1
        );
    }

    #[test]
    fn doom_loop_detects_period2_oscillation_and_ignores_synthetic_markers() {
        let history = vec![
            Message::user_text("go"),
            tool_asst(&[("c1", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c2", "edit_file", json!({ "p": "b" }))]),
            Message::synthetic_user_text("<tool_call_truncated>note</tool_call_truncated>", 2),
            tool_asst(&[("c3", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c4", "edit_file", json!({ "p": "b" }))]),
            tool_asst(&[("c5", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c6", "edit_file", json!({ "p": "b" }))]),
            tool_asst(&[("c7", "read_file", json!({ "p": "a" }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(&history, "c7", "read_file", &json!({ "p": "a" })),
            3
        );
        assert_eq!(
            count_consecutive_identical_calls(&history, "c5", "read_file", &json!({ "p": "a" })),
            2
        );
    }

    #[test]
    fn doom_loop_detects_period3_to_6_cycles() {
        let history = vec![
            Message::user_text("go"),
            tool_asst(&[("c1", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c2", "edit_file", json!({ "p": "a", "v": 1 }))]),
            tool_asst(&[("c3", "shell", json!({ "cmd": "cargo check" }))]),
            tool_asst(&[("c4", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c5", "edit_file", json!({ "p": "a", "v": 1 }))]),
            tool_asst(&[("c6", "shell", json!({ "cmd": "cargo check" }))]),
            tool_asst(&[("c7", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c8", "edit_file", json!({ "p": "a", "v": 1 }))]),
            tool_asst(&[("c9", "shell", json!({ "cmd": "cargo check" }))]),
            tool_asst(&[("c10", "read_file", json!({ "p": "a" }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(&history, "c10", "read_file", &json!({ "p": "a" })),
            3
        );
    }

    #[test]
    fn doom_loop_detects_repeated_normalized_error_signatures_across_arg_tweaks() {
        let history = vec![
            Message::user_text("fix build"),
            tool_asst(&[("c1", "shell", json!({ "cmd": "cargo test --a" }))]),
            tool_err(
                "c1",
                "shell",
                "error[E0425]: cannot find value `foo` at src/lib.rs:12:5 (pid 1001)",
            ),
            tool_asst(&[("c2", "shell", json!({ "cmd": "cargo test --b" }))]),
            tool_err(
                "c2",
                "shell",
                "error[E0425]: cannot find value `foo` at src/lib.rs:18:9 (pid 2042)",
            ),
            tool_asst(&[("c3", "shell", json!({ "cmd": "cargo test --c" }))]),
            tool_err(
                "c3",
                "shell",
                "error[E0425]: cannot find value `foo` at src/lib.rs:24:3 (pid 9999)",
            ),
            tool_asst(&[("c4", "shell", json!({ "cmd": "cargo test --d" }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(
                &history,
                "c4",
                "shell",
                &json!({ "cmd": "cargo test --d" })
            ),
            3
        );
    }

    #[test]
    fn doom_loop_detects_same_file_edit_churn_without_progress_and_allows_clean_edits() {
        let churn_history = vec![
            Message::user_text("edit"),
            tool_asst(&[(
                "e1",
                "edit_file",
                json!({ "path": "./src/main.rs", "v": 1 }),
            )]),
            tool_err("e1", "edit_file", "old_text not found near line 10"),
            tool_asst(&[("e2", "edit_file", json!({ "path": "src/main.rs", "v": 2 }))]),
            tool_err("e2", "edit_file", "old_text mismatch at line 20"),
            tool_asst(&[("e3", "edit_file", json!({ "path": "src\\main.rs", "v": 3 }))]),
            tool_err("e3", "edit_file", "patch failed"),
            tool_asst(&[("e4", "edit_file", json!({ "path": "src/main.rs", "v": 4 }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(
                &churn_history,
                "e4",
                "edit_file",
                &json!({ "path": "src/main.rs", "v": 4 })
            ),
            3
        );

        let clean_history = vec![
            Message::user_text("refactor"),
            tool_asst(&[("e1", "edit_file", json!({ "path": "src/main.rs", "v": 1 }))]),
            tool_ok("e1", "edit_file", "ok"),
            tool_asst(&[("e2", "edit_file", json!({ "path": "src/main.rs", "v": 2 }))]),
            tool_ok("e2", "edit_file", "ok"),
            tool_asst(&[("e3", "edit_file", json!({ "path": "src/main.rs", "v": 3 }))]),
            tool_ok("e3", "edit_file", "ok"),
            tool_asst(&[("e4", "edit_file", json!({ "path": "src/main.rs", "v": 4 }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(
                &clean_history,
                "e4",
                "edit_file",
                &json!({ "path": "src/main.rs", "v": 4 })
            ),
            0
        );
    }

    #[test]
    fn doom_loop_allows_five_iteration_tdd_and_different_commands_while_catching_stuck_loop() {
        let header = format!(
            "============================= test session starts ==============================\n\
             platform linux -- Python 3.13.9, pytest-8.3.0, pluggy-1.5.0\n\
             rootdir: /workspace/repo\n\
             plugins: anyio-4.0.0, cov-5.0.0\n{}\n",
            "collecting ... ".repeat(15)
        );
        let is_ro = |name: &str| matches!(name, "read_file" | "search_files");

        // (a) 5-iteration TDD (edit -> failing pytest x4 -> edit -> pytest): NEVER denied.
        let mut tdd = vec![Message::user_text("fix foo.py")];
        for i in 1..=4 {
            let e_id = format!("e{i}");
            let t_id = format!("t{i}");
            tdd.push(tool_asst(&[(
                &e_id,
                "edit_file",
                json!({ "path": "foo.py", "v": i }),
            )]));
            assert_eq!(
                count_consecutive_identical_calls_with_meta(
                    &tdd,
                    &e_id,
                    "edit_file",
                    &json!({ "path": "foo.py", "v": i }),
                    is_ro,
                ),
                0,
                "edit iteration {i} must not trigger churn"
            );
            tdd.push(tool_ok(&e_id, "edit_file", "ok"));
            tdd.push(tool_asst(&[(
                &t_id,
                "shell",
                json!({ "command": "pytest" }),
            )]));
            let pytest_streak = count_consecutive_identical_calls_with_meta(
                &tdd,
                &t_id,
                "shell",
                &json!({ "command": "pytest" }),
                is_ro,
            );
            assert!(
                pytest_streak <= 1,
                "pytest iteration {i} after successful edit must not accumulate error streak (got {pytest_streak})"
            );
            tdd.push(tool_err(
                &t_id,
                "shell",
                &format!("{header}FAILED test_foo.py::test_case_{i} - AssertionError: case {i}"),
            ));
        }
        tdd.push(tool_asst(&[(
            "e5",
            "edit_file",
            json!({ "path": "foo.py", "v": 5 }),
        )]));
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &tdd,
                "e5",
                "edit_file",
                &json!({ "path": "foo.py", "v": 5 }),
                is_ro,
            ),
            0
        );
        tdd.push(tool_ok("e5", "edit_file", "ok"));
        tdd.push(tool_asst(&[(
            "t5",
            "shell",
            json!({ "command": "pytest" }),
        )]));
        let t5_streak = count_consecutive_identical_calls_with_meta(
            &tdd,
            "t5",
            "shell",
            &json!({ "command": "pytest" }),
            is_ro,
        );
        assert!(
            t5_streak <= 1,
            "5th TDD pytest run must stay well below doom-loop limit (got {t5_streak})"
        );

        // (b) 3 failing pytest runs with the SAME command & identical 500B header but distinct
        // tail failures must NOT collide even without intervening edits.
        let mut distinct_tails = vec![Message::user_text("probe failures")];
        for (idx, failure) in [
            "AssertionError: alpha mismatch",
            "ValueError: beta invalid",
            "KeyError: gamma missing",
        ]
        .iter()
        .enumerate()
        {
            let id = format!("d{idx}");
            distinct_tails.push(tool_asst(&[(
                &id,
                "shell",
                json!({ "command": "pytest", "attempt": idx }),
            )]));
            distinct_tails.push(tool_err(&id, "shell", &format!("{header}FAILED {failure}")));
        }
        distinct_tails.push(tool_asst(&[(
            "d3",
            "shell",
            json!({ "command": "pytest", "attempt": 3 }),
        )]));
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &distinct_tails,
                "d3",
                "shell",
                &json!({ "command": "pytest", "attempt": 3 }),
                is_ro,
            ),
            1,
            "identical pytest headers with distinct tail failures must not collide"
        );

        // (c) 3 consecutive identical failing `pytest` calls with ZERO edits in between:
        // caught cleanly on 4th `pytest`, does NOT block `shell("git status")` / `git diff`,
        // and `[TOOL_DENIED]` never feeds back into a lockout.
        let same_err = format!("{header}FAILED test_foo.py::test_same - AssertionError: boom");
        let mut stuck = vec![Message::user_text("run tests")];
        for i in 1..=3 {
            let id = format!("p{i}");
            stuck.push(tool_asst(&[(&id, "shell", json!({ "command": "pytest" }))]));
            stuck.push(tool_err(&id, "shell", &same_err));
            if i == 1 {
                stuck.push(tool_asst(&[(
                    "r1",
                    "read_file",
                    json!({ "path": "foo.py" }),
                )]));
                stuck.push(tool_ok("r1", "read_file", "def foo(): pass"));
            }
        }
        stuck.push(tool_asst(&[(
            "p4",
            "shell",
            json!({ "command": "pytest" }),
        )]));
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &stuck,
                "p4",
                "shell",
                &json!({ "command": "pytest" }),
                is_ro,
            ),
            3
        );
        stuck.push(tool_err(
            "p4",
            "shell",
            "[TOOL_DENIED] doom-loop guard blocked `shell`",
        ));
        stuck.push(tool_asst(&[(
            "g1",
            "shell",
            json!({ "command": "git status" }),
        )]));
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &stuck,
                "g1",
                "shell",
                &json!({ "command": "git status" }),
                is_ro,
            ),
            0,
            "different command `git status` must NOT be blocked by failing pytest streak"
        );
        stuck.push(tool_ok("g1", "shell", "M foo.py"));
        stuck.push(tool_asst(&[(
            "g2",
            "shell",
            json!({ "command": "git diff" }),
        )]));
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &stuck,
                "g2",
                "shell",
                &json!({ "command": "git diff" }),
                is_ro,
            ),
            0
        );
    }

    #[test]
    fn doom_loop_blocks_both_parallel_siblings_after_three_identical_errors() {
        let is_ro = |name: &str| name == "read_file";
        let history = vec![
            Message::user_text("read missing file"),
            tool_asst(&[(
                "r1",
                "read_file",
                json!({ "path": "missing.rs", "offset": 1 }),
            )]),
            tool_err("r1", "read_file", "No such file or directory: missing.rs"),
            tool_asst(&[(
                "r2",
                "read_file",
                json!({ "path": "missing.rs", "offset": 2 }),
            )]),
            tool_err("r2", "read_file", "No such file or directory: missing.rs"),
            tool_asst(&[(
                "r3",
                "read_file",
                json!({ "path": "missing.rs", "offset": 3 }),
            )]),
            tool_err("r3", "read_file", "No such file or directory: missing.rs"),
            // Parallel batch [call1, call2]: neither has a ToolResult yet when dispatched.
            tool_asst(&[
                (
                    "call1",
                    "read_file",
                    json!({ "path": "missing.rs", "offset": 4 }),
                ),
                (
                    "call2",
                    "read_file",
                    json!({ "path": "missing.rs", "offset": 5 }),
                ),
            ]),
        ];
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &history,
                "call1",
                "read_file",
                &json!({ "path": "missing.rs", "offset": 4 }),
                is_ro,
            ),
            3,
            "first parallel sibling must observe 3 prior identical errors"
        );
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &history,
                "call2",
                "read_file",
                &json!({ "path": "missing.rs", "offset": 5 }),
                is_ro,
            ),
            3,
            "second parallel sibling must NOT bypass doom-loop due to unresolved in-flight call1"
        );
    }

    #[test]
    fn doom_loop_tolerates_bounded_readonly_pending_polls_without_disabling_cap() {
        let is_ro = |name: &str| name == "poll_bg";
        let args = json!({ "proc_id": "proc_1", "wait_for_exit": true });
        let mut history = vec![Message::user_text("wait for background build")];
        for i in 1..=4 {
            let cid = format!("p{i}");
            history.push(tool_asst(&[(&cid, "poll_bg", args.clone())]));
            let mut tr = elfin_ir::ToolResultMessage::new(
                cid,
                "poll_bg".to_string(),
                vec![UserContent::text(format!(
                    "proc_id=proc_1 status=running duration_ms={}",
                    i * 30_000
                ))],
                false,
                i as u64,
            );
            tr.check = Some(elfin_ir::CheckObservation::Pending);
            history.push(Message::ToolResult(tr));
        }
        history.push(tool_asst(&[("p5", "poll_bg", args.clone())]));
        let after_4 =
            count_consecutive_identical_calls_with_meta(&history, "p5", "poll_bg", &args, is_ro);
        assert!(
            after_4 < 3,
            "4 read-only Pending polls must NOT trip the 3-call doom-loop lockout (got {after_4})"
        );

        // Replace trailing p5 with completed Pending results up to 9 total -> must still hit >= 3!
        history.pop();
        for i in 5..=9 {
            let cid = format!("p{i}");
            history.push(tool_asst(&[(&cid, "poll_bg", args.clone())]));
            let mut tr = elfin_ir::ToolResultMessage::new(
                cid,
                "poll_bg".to_string(),
                vec![UserContent::text("status=running")],
                false,
                i as u64,
            );
            tr.check = Some(elfin_ir::CheckObservation::Pending);
            history.push(Message::ToolResult(tr));
        }
        history.push(tool_asst(&[("p10", "poll_bg", args.clone())]));
        let after_9 =
            count_consecutive_identical_calls_with_meta(&history, "p10", "poll_bg", &args, is_ro);
        assert!(
            after_9 >= 3,
            "runaway Pending polling must remain bounded and trigger doom-loop at 9 polls (got {after_9})"
        );
    }
}
