//! In-process [`ToolPolicy`] & fail-closed [`ApprovalProvider`] for tool governance:
//! - Approval gating based on `ToolSpec.read_only` (strict fail-closed when missing or errored);
//! - O(1) trailing-window doom-loop detection (period-1 identical repeats and period-2 `A→B→A→B`
//!   oscillation) via canonical `(tool_name, arguments)` comparison;
//! - Large-output spill-to-disk with collision-free `{pid}_{seq}` filenames and bounded directory
//!   retention before kernel truncation so full outputs remain retrievable.

use crate::error::{EngineErrorKind, EngineResult};
use corin::core::sync::Mutex;
use corin::core::{BoxFuture, CancelToken};
pub use elfin_ir::canonical_json_string;
use elfin_ir::{ContentBlock, Message, ToolExecutionOutput, UserContent};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const TOOL_DENIED_PREFIX: &str = "[TOOL_DENIED]";
const DOOM_LOOP_WINDOW: usize = 36;
const DOOM_LOOP_MAX_PERIOD: usize = 6;
const DEFAULT_MAX_SPILL_FILES: usize = 64;
static SPILL_FILE_SEQ: AtomicU64 = AtomicU64::new(1);
static SPILL_PRUNE_LOCK: Mutex<()> = Mutex::const_new(());

/// Context describing an impending or finished tool execution for policy evaluation.
#[derive(Debug, Clone)]
pub struct ToolCallContext {
    pub session_id: String,
    pub run_id: String,
    pub turn: u32,
    pub tool_call_id: String,
    pub tool_name: String,
    pub arguments: Value,
    /// `true` when `tools@1::list` declared `ToolSpec.read_only == true`.
    pub read_only: bool,
    /// `true` when `tools@1::list` declared `ToolSpec.parallel_safe == true`.
    pub parallel_safe: bool,
    /// Extended governance annotations from `ToolSpec.annotations`.
    pub annotations: elfin_ir::ToolAnnotations,
    /// Trailing identical or period-2 oscillating call streak immediately preceding this call.
    pub consecutive_identical_calls: u32,
    /// Optional least-privilege rule suggestions propagated from `permission@1` to `approval@1`.
    pub suggested_rules: Vec<elfin_ir::PermissionRule>,
    /// Active permission mode propagated from `permission@1` to `approval@1`.
    pub current_mode: Option<elfin_ir::PermissionMode>,
    /// Optional concise risk explanation propagated from `permission@1` (e.g. Auto Mode classifier
    /// reason or doom-loop warning).
    pub risk_reason: Option<String>,
    /// Alternative permission modes `permission@1` allows switching into from this prompt.
    pub switchable_modes: Vec<elfin_ir::PermissionMode>,
}

/// Decision returned by [`ToolPolicy::before_tool`].
#[derive(Debug, Clone, PartialEq)]
pub enum ToolDecision {
    /// Proceed with the original tool arguments.
    Allow,
    /// Proceed with sanitized or rewritten tool arguments.
    AllowWithArgs(Value),
    /// Reject execution fail-closed without invoking `tools@1::execute`, returning an error
    /// `ToolResultMessage` carrying `reason` so the model can recover or pivot.
    Deny { reason: String },
}

/// Decision returned by an [`ApprovalProvider`] for side-effecting tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approve,
    /// Approve this invocation and register a least-privilege session rule with `permission@1`.
    ApproveWithRule(elfin_ir::PermissionRule),
    /// Approve this invocation and ask `permission@1` to atomically switch to `mode`.
    ApproveAndSwitchMode(elfin_ir::PermissionMode),
    Deny {
        reason: String,
    },
}

/// Async approval callback for tools requiring explicit confirmation (e.g. write/shell).
pub trait ApprovalProvider: Send + Sync {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>>;
}

/// Corin-service-backed [`ApprovalProvider`] calling `"approval@1"::decide` with cooperative
/// Decision trait governing pre-dispatch validation/approval and post-dispatch output shaping.
pub trait ToolPolicy: Send + Sync {
    fn before_tool(
        &self,
        ctx: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolDecision>>;

    fn after_tool(
        &self,
        ctx: ToolCallContext,
        output: ToolExecutionOutput,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
        let _ = (ctx, cancel);
        Box::pin(async move { Ok(output) })
    }
}

/// Permissive policy (direct execution without approval prompts or doom-loop blocking).
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllToolPolicy;

impl ToolPolicy for AllowAllToolPolicy {
    fn before_tool(
        &self,
        _ctx: ToolCallContext,
        _cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolDecision>> {
        Box::pin(async { Ok(ToolDecision::Allow) })
    }
}

/// Production tool governance policy combining:
/// 1. Doom-loop protection (`max_consecutive_identical_calls`, default `Some(3)`, covering both
///    identical repeats and period-2 `A→B→A→B` oscillation);
/// 2. Fail-closed approval gating for side-effecting (`read_only == false`) tools;
/// 3. Optional spill-to-disk for oversized tool outputs (`spill_dir` + `spill_threshold_bytes` +
///    bounded file count retention).
#[derive(Clone)]
pub struct GovernedToolPolicy {
    require_approval_for_writes: bool,
    approval_provider: Option<Arc<dyn ApprovalProvider>>,
    max_consecutive_identical_calls: Option<u32>,
    spill_dir: Option<PathBuf>,
    spill_threshold_bytes: usize,
    max_spill_files: usize,
}

impl Default for GovernedToolPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl GovernedToolPolicy {
    /// Construct a fail-closed governed policy:
    /// - Side-effecting tools (`read_only == false`) require approval (denied if no
    ///   [`ApprovalProvider`] is attached);
    /// - Blocks more than 3 consecutive identical or oscillating tool calls (`Some(3)`).
    pub fn new() -> Self {
        Self {
            require_approval_for_writes: true,
            approval_provider: None,
            max_consecutive_identical_calls: Some(3),
            spill_dir: None,
            spill_threshold_bytes: 24 * 1024,
            max_spill_files: DEFAULT_MAX_SPILL_FILES,
        }
    }

    pub fn with_require_approval_for_writes(mut self, required: bool) -> Self {
        self.require_approval_for_writes = required;
        self
    }

    pub fn with_approval_provider(mut self, provider: Arc<dyn ApprovalProvider>) -> Self {
        self.approval_provider = Some(provider);
        self
    }

    pub fn with_max_consecutive_identical_calls(mut self, max_calls: Option<u32>) -> Self {
        self.max_consecutive_identical_calls = max_calls;
        self
    }

    pub fn with_spill(mut self, dir: impl Into<PathBuf>, threshold_bytes: usize) -> Self {
        self.spill_dir = Some(dir.into());
        self.spill_threshold_bytes = threshold_bytes.max(1024);
        self
    }

    pub fn with_max_spill_files(mut self, max_files: usize) -> Self {
        self.max_spill_files = max_files.max(1);
        self
    }
}

impl ToolPolicy for GovernedToolPolicy {
    fn before_tool(
        &self,
        ctx: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolDecision>> {
        if let Some(limit) = self.max_consecutive_identical_calls {
            if limit > 0 && ctx.consecutive_identical_calls >= limit {
                let reason = format!(
                    "doom-loop guard blocked `{}` after {} consecutive repeating/oscillating calls; vary arguments or strategy",
                    ctx.tool_name, ctx.consecutive_identical_calls
                );
                return Box::pin(async move { Ok(ToolDecision::Deny { reason }) });
            }
        }

        if !self.require_approval_for_writes || ctx.read_only {
            return Box::pin(async { Ok(ToolDecision::Allow) });
        }

        let Some(provider) = self.approval_provider.clone() else {
            let reason = format!(
                "tool `{}` is not read_only and requires approval, but no ApprovalProvider is configured (fail-closed)",
                ctx.tool_name
            );
            return Box::pin(async move { Ok(ToolDecision::Deny { reason }) });
        };

        Box::pin(async move {
            match provider.approve(ctx, cancel).await {
                Ok(
                    ApprovalDecision::Approve
                    | ApprovalDecision::ApproveWithRule(_)
                    | ApprovalDecision::ApproveAndSwitchMode(_),
                ) => Ok(ToolDecision::Allow),
                Ok(ApprovalDecision::Deny { reason }) => Ok(ToolDecision::Deny { reason }),
                Err(err) if err.kind == EngineErrorKind::Cancelled => Err(err),
                Err(err) => Ok(ToolDecision::Deny {
                    reason: format!("approval provider failed (fail-closed): {err}"),
                }),
            }
        })
    }

    fn after_tool(
        &self,
        ctx: ToolCallContext,
        mut output: ToolExecutionOutput,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
        let Some(spill_dir) = self.spill_dir.clone() else {
            return Box::pin(async move { Ok(output) });
        };
        let threshold = self.spill_threshold_bytes;
        let max_spill_files = self.max_spill_files;
        Box::pin(async move {
            let total_text_bytes: usize = output
                .content
                .iter()
                .map(|c| match c {
                    UserContent::Text { text } => text.len(),
                    UserContent::Image(_) => 0,
                })
                .fold(0usize, usize::saturating_add);
            if total_text_bytes <= threshold {
                return Ok(output);
            }

            let mut full_text = String::with_capacity(total_text_bytes);
            let mut retained = Vec::new();
            for item in output.content.drain(..) {
                match item {
                    UserContent::Text { text } => full_text.push_str(&text),
                    UserContent::Image(img) => retained.push(UserContent::Image(img)),
                }
            }

            let head_budget = (threshold / 5).min(2048);
            let tail_budget = (threshold / 5).min(2048);
            let head = floor_prefix(&full_text, head_budget).to_string();
            let tail_start = ceil_suffix_start(&full_text, tail_budget).max(head.len());
            let tail = full_text[tail_start..].to_string();

            let pid = std::process::id();
            let seq = SPILL_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let file_name = format!(
                "spill_{pid}_{seq:06}_{}_{}.txt",
                sanitize_filename_token(&ctx.run_id),
                sanitize_filename_token(&ctx.tool_call_id)
            );
            let spill_path = spill_dir.join(file_name);
            let spill_path_for_task = spill_path.clone();
            let write_ok = corin::core::run_blocking_io(cancel, move |task_cancel| {
                let ok = elfin_fs::atomic_write_with_cancel(
                    &spill_path_for_task,
                    full_text.as_bytes(),
                    elfin_fs::AtomicWriteOptions::durable(),
                    || task_cancel.is_cancelled(),
                )
                .is_ok();
                if ok {
                    prune_old_spill_files(&spill_dir, max_spill_files, &spill_path_for_task);
                }
                ok
            })
            .await
            .unwrap_or(false);
            let spill_note = if write_ok {
                format!(
                    "[full output ({total_text_bytes} bytes) spilled to: {}]",
                    spill_path.display()
                )
            } else {
                format!("[output spill failed for {total_text_bytes} bytes; showing preview]")
            };

            let preview = format!("{head}\n{spill_note}\n{tail}");

            output.content.push(UserContent::text(preview));
            output.content.extend(retained);
            Ok(output)
        })
    }
}

fn prune_old_spill_files(dir: &Path, max_files: usize, keep_path: &Path) {
    let _guard = SPILL_PRUNE_LOCK.lock();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut spill_files: Vec<(std::time::SystemTime, String, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?.to_string();
            if !name.starts_with("spill_") || !name.ends_with(".txt") {
                return None;
            }
            let modified = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::UNIX_EPOCH);
            Some((modified, name, path))
        })
        .collect();
    if spill_files.len() <= max_files {
        return;
    }
    // Sort oldest first; tie-break by filename (includes monotonic seq).
    spill_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let to_remove = spill_files.len().saturating_sub(max_files);
    let mut removed = 0usize;
    for (_, _, path) in spill_files {
        if removed >= to_remove {
            break;
        }
        if path == keep_path {
            continue;
        }
        let _ = std::fs::remove_file(&path);
        removed += 1;
    }
}

struct PriorToolCall {
    name: String,
    canonical_args: String,
    edit_file_path: Option<String>,
    is_error: bool,
    error_signature: Option<String>,
}

fn is_file_edit_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "edit_file"
            | "write_file"
            | "patch_file"
            | "apply_patch"
            | "str_replace_editor"
            | "replace_file_content"
            | "multi_replace_file_content"
    )
}

fn extract_edit_file_path(tool_name: &str, args: &Value) -> Option<String> {
    if !is_file_edit_tool(tool_name) {
        return None;
    }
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

/// Normalize a tool error message into a stable signature for loop detection:
/// lowercases, collapses whitespace, and replaces hex addresses and digit runs (line numbers,
/// PIDs, timestamps, byte counts) with `#` so repeated identical errors with minor line/offset
/// shifts still match.
fn normalize_tool_error_signature(tr: &elfin_ir::ToolResultMessage) -> Option<String> {
    if !tr.is_error {
        return None;
    }
    let mut raw = String::new();
    for item in &tr.content {
        if let UserContent::Text { text } = item {
            if !raw.is_empty() {
                raw.push(' ');
            }
            let remaining = 256usize.saturating_sub(raw.len());
            if remaining == 0 {
                break;
            }
            let cut = crate::config::floor_char_boundary(text, remaining);
            raw.push_str(&text[..cut]);
        }
    }
    let mut norm = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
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
/// since the most recent real non-synthetic user message, covering:
/// 1. Period-1..6 repeating exact call cycles (`A, A, A -> A`, `A, B, A, B -> A`, ..., up to period 6);
/// 2. Repeated edits/churn on the same file path without progress (failed edits or edit-then-error
///    cycles on the same path);
/// 3. Repeated identical normalized tool-error signatures for the same tool regardless of minor
///    argument tweaks.
pub fn count_consecutive_identical_calls(
    history: &[Message],
    current_call_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> u32 {
    if history.is_empty() {
        return 0;
    }
    let target = (tool_name.to_string(), canonical_json_string(arguments));
    let target_edit_path = extract_edit_file_path(tool_name, arguments);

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
                        rev_prior.push(PriorToolCall {
                            name: name.clone(),
                            canonical_args: canonical_json_string(args),
                            edit_file_path: extract_edit_file_path(name, args),
                            is_error: tr.is_some_and(|r| r.is_error),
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
        let mut offset = 0usize;
        while offset + period <= rev_prior.len() {
            let matches_pattern = (0..period).all(|j| {
                rev_prior[offset + j].name == rev_prior[j].name
                    && rev_prior[offset + j].canonical_args == rev_prior[j].canonical_args
            });
            if matches_pattern {
                repeats = repeats.saturating_add(1);
                offset += period;
            } else {
                break;
            }
        }
        streak_cycle = streak_cycle.max(repeats);
    }

    // (b) Repeated edits/churn on the same file path without progress:
    // count consecutive prior edits targeting `target_edit_path` where either the edit itself
    // failed OR an intervening call failed with no succeeding edit to another file and no
    // succeeding non-edit verification between edits.
    let mut streak_file_churn = 0u32;
    if let Some(ref target_path) = target_edit_path {
        let mut saw_error_since_edit = false;
        let mut saw_clean_verify = false;
        for prior in &rev_prior {
            match prior.edit_file_path.as_deref() {
                Some(path) if path == target_path.as_str() => {
                    if prior.is_error || (saw_error_since_edit && !saw_clean_verify) {
                        streak_file_churn = streak_file_churn.saturating_add(1);
                        saw_error_since_edit = false;
                        saw_clean_verify = false;
                    } else {
                        break;
                    }
                }
                Some(_) => {
                    // Edited a different file -> real cross-file progress.
                    break;
                }
                None => {
                    if prior.is_error {
                        saw_error_since_edit = true;
                    } else if matches!(prior.name.as_str(), "shell" | "run_command" | "bash") {
                        saw_clean_verify = true;
                    }
                }
            }
        }
    }

    // (c) Repeated identical normalized tool-error signatures for `tool_name` regardless of
    // minor argument tweaks.
    let mut streak_error_sig = 0u32;
    let mut expected_sig: Option<&str> = None;
    for prior in &rev_prior {
        if prior.name != tool_name {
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

fn sanitize_filename_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "item".to_string()
    } else {
        cleaned
    }
}

fn floor_prefix(s: &str, max_bytes: usize) -> &str {
    &s[..crate::config::floor_char_boundary(s, max_bytes)]
}

fn ceil_suffix_start(s: &str, max_tail_bytes: usize) -> usize {
    crate::config::ceil_char_boundary(s, s.len().saturating_sub(max_tail_bytes))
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
        // Repeated failed/unprogressed edits on the same file path -> triggers streak 3.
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

        // Legitimate clean sequential edits to the same file must NOT false-positive.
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

    fn dummy_tool_ctx() -> ToolCallContext {
        ToolCallContext {
            session_id: "sess1".into(),
            run_id: "run1".into(),
            turn: 1,
            tool_call_id: "call1".into(),
            tool_name: "shell".into(),
            arguments: json!({}),
            read_only: false,
            parallel_safe: false,
            annotations: elfin_ir::ToolAnnotations::default(),
            consecutive_identical_calls: 0,
            suggested_rules: Vec::new(),
            current_mode: None,
            risk_reason: None,
            switchable_modes: Vec::new(),
        }
    }

    #[tokio::test]
    async fn governed_after_tool_spills_content_atomically_and_preserves_context_blocks() {
        // Without spill_dir: output and typed context_blocks pass through untouched.
        let policy_no_spill = GovernedToolPolicy::new();
        let ctx_block = "[project guidance: AGENTS.md]\nFollow workspace conventions.".to_string();
        let out = ToolExecutionOutput::ok_text("small output")
            .with_context_blocks(vec![ctx_block.clone()]);
        let res = policy_no_spill
            .after_tool(dummy_tool_ctx(), out, CancelToken::new())
            .await
            .unwrap();
        assert_eq!(res.context_blocks, vec![ctx_block.clone()]);

        // With spill_dir: oversized content (even starting with spoofed `[tool context] `)
        // is atomically spilled to disk (0o600 on Unix), while typed `context_blocks` stays intact.
        let spill_dir = std::env::temp_dir().join(format!(
            "elfin_spill_atomic_test_{}_{}",
            std::process::id(),
            SPILL_FILE_SEQ.load(Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&spill_dir);
        let policy_spill = GovernedToolPolicy::new().with_spill(&spill_dir, 1024);
        let payload = format!("[tool context] HEADER {} TAIL_MARKER", "x".repeat(2048));
        let res = policy_spill
            .after_tool(
                dummy_tool_ctx(),
                ToolExecutionOutput::ok_text(payload.clone())
                    .with_context_blocks(vec![ctx_block.clone()]),
                CancelToken::new(),
            )
            .await
            .unwrap();
        let UserContent::Text { text: preview } = &res.content[0] else {
            panic!("expected text preview");
        };
        assert!(preview.contains("spilled to:"), "{preview}");
        assert!(preview.contains("TAIL_MARKER"), "{preview}");
        assert_eq!(
            res.context_blocks,
            vec![ctx_block],
            "typed context_blocks must stay untouched across spill"
        );

        let entries: Vec<PathBuf> = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .collect();
        assert_eq!(entries.len(), 1);
        let disk_text = std::fs::read_to_string(&entries[0]).unwrap();
        assert_eq!(disk_text, payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&entries[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "spill file must have mode 0o600, got {mode:#o}"
            );
        }
        let _ = std::fs::remove_dir_all(&spill_dir);
    }
}
