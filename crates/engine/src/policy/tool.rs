//! In-process [`ToolPolicy`] & fail-closed [`ApprovalProvider`] for tool governance:
//! - Approval gating based on `ToolSpec.read_only` (strict fail-closed when missing or errored);
//! - Stateless doom-loop detection via canonical `(tool_name, arguments)` history comparison;
//! - Large-output spill-to-disk before kernel truncation so full outputs remain retrievable.

use crate::error::EngineResult;
use cordis::core::{BoxFuture, CancelToken};
use cordis_agent_ir::{ContentBlock, Message, ToolExecutionOutput, UserContent};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

pub const TOOL_DENIED_PREFIX: &str = "[TOOL_DENIED]";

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
    /// Number of consecutive immediately preceding identical `(tool_name, canonical_arguments)`
    /// calls already present in authoritative session history.
    pub consecutive_identical_calls: u32,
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
    Deny { reason: String },
}

/// In-process async approval callback for tools requiring explicit confirmation (e.g. write/shell).
pub trait ApprovalProvider: Send + Sync {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>>;
}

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

/// Default permissive policy (preserves direct execution without approval prompts).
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
/// 1. Doom-loop protection (`max_consecutive_identical_calls`, default `Some(3)`);
/// 2. Fail-closed approval gating for side-effecting (`read_only == false`) tools;
/// 3. Optional spill-to-disk for oversized tool outputs (`spill_dir` + `spill_threshold_bytes`).
#[derive(Clone)]
pub struct GovernedToolPolicy {
    require_approval_for_writes: bool,
    approval_provider: Option<Arc<dyn ApprovalProvider>>,
    max_consecutive_identical_calls: Option<u32>,
    spill_dir: Option<PathBuf>,
    spill_threshold_bytes: usize,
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
    /// - Blocks more than 3 consecutive identical tool calls (`Some(3)`).
    pub fn new() -> Self {
        Self {
            require_approval_for_writes: true,
            approval_provider: None,
            max_consecutive_identical_calls: Some(3),
            spill_dir: None,
            spill_threshold_bytes: 24 * 1024,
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
                    "doom-loop guard blocked `{}` after {} consecutive identical calls; vary arguments or strategy",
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
                Ok(ApprovalDecision::Approve) => Ok(ToolDecision::Allow),
                Ok(ApprovalDecision::Deny { reason }) => Ok(ToolDecision::Deny { reason }),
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
        _cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
        let Some(spill_dir) = self.spill_dir.clone() else {
            return Box::pin(async move { Ok(output) });
        };
        let threshold = self.spill_threshold_bytes;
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
            let mut kept_images = Vec::new();
            for item in output.content.drain(..) {
                match item {
                    UserContent::Text { text } => full_text.push_str(&text),
                    UserContent::Image(img) => kept_images.push(UserContent::Image(img)),
                }
            }

            let file_name = format!(
                "spill_{}_{}.txt",
                sanitize_filename_token(&ctx.run_id),
                sanitize_filename_token(&ctx.tool_call_id)
            );
            let spill_path = spill_dir.join(file_name);
            let spill_note = if std::fs::create_dir_all(&spill_dir).is_ok()
                && std::fs::write(&spill_path, full_text.as_bytes()).is_ok()
            {
                format!(
                    "[full output ({total_text_bytes} bytes) spilled to: {}]",
                    spill_path.display()
                )
            } else {
                format!("[output spill failed for {total_text_bytes} bytes; showing preview]")
            };

            let head_budget = (threshold / 5).min(2048);
            let tail_budget = (threshold / 5).min(2048);
            let head = floor_prefix(&full_text, head_budget);
            let tail_start = ceil_suffix_start(&full_text, tail_budget).max(head.len());
            let tail = &full_text[tail_start..];
            let preview = format!("{head}\n{spill_note}\n{tail}");

            output.content.push(UserContent::text(preview));
            output.content.extend(kept_images);
            Ok(output)
        })
    }
}

/// Produce a deterministic JSON string with recursively sorted object keys so equivalent JSON
/// arguments compare identically regardless of field order.
pub fn canonical_json_string(value: &Value) -> String {
    fn canonicalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let sorted: BTreeMap<&String, Value> =
                    map.iter().map(|(k, val)| (k, canonicalize(val))).collect();
                let mut out = serde_json::Map::with_capacity(sorted.len());
                for (k, val) in sorted {
                    out.insert(k.clone(), val);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(canonicalize).collect()),
            other => other.clone(),
        }
    }
    canonicalize(value).to_string()
}

/// Count how many consecutive immediately preceding tool calls in `history` match
/// `(tool_name, canonical_args)` strictly prior to `current_call_id` (stopping at any different
/// tool call or user turn).
pub fn count_consecutive_identical_calls(
    history: &[Message],
    current_call_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> u32 {
    let target_args = canonical_json_string(arguments);
    let mut prior_calls: Vec<(&str, String)> = Vec::new();

    for msg in history {
        match msg {
            Message::User { .. } => {
                // A fresh user input resets the consecutive identical-call streak.
                prior_calls.clear();
            }
            Message::Assistant(asst) => {
                for block in &asst.content {
                    if let ContentBlock::ToolCall {
                        id,
                        name,
                        arguments: args,
                        incomplete: false,
                        ..
                    } = block
                    {
                        if id == current_call_id {
                            return count_trailing_matches(&prior_calls, tool_name, &target_args);
                        }
                        prior_calls.push((name.as_str(), canonical_json_string(args)));
                    }
                }
            }
            Message::ToolResult(_) => {}
        }
    }

    count_trailing_matches(&prior_calls, tool_name, &target_args)
}

fn count_trailing_matches(calls: &[(&str, String)], tool_name: &str, target_args: &str) -> u32 {
    let mut streak = 0u32;
    for (name, args) in calls.iter().rev() {
        if *name == tool_name && args == target_args {
            streak = streak.saturating_add(1);
        } else {
            break;
        }
    }
    streak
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
    if max_bytes >= s.len() {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

fn ceil_suffix_start(s: &str, max_tail_bytes: usize) -> usize {
    let mut idx = s.len().saturating_sub(max_tail_bytes);
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_agent_ir::{Api, AssistantMessage, StopReason, Usage};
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
}
