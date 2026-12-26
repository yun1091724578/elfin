//! Pure, zero-async routing matrix for `Done` assistant messages (ADR 0001 §2 Decision 4 +
//! ADR 0002 §3 `route.rs`):
//! - Canonicalizes empty or colliding `tool_call_id`s in authoritative history before execution;
//! - Maps all `8 StopReason × 5 TurnOutputShape` combinations deterministically into [`RouteAction`].

use crate::tools::PendingCall;
use elfin_ir::{AssistantMessage, ContentBlock, Message, StopReason};
use std::collections::HashSet;

const SYNTHETIC_TOOL_CALL_ID_MAX_LEN: usize = 40;

/// Pure routing classification of the output blocks present on a `Done` assistant message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TurnOutputShape {
    /// At least one closed (`incomplete == false`) `ToolCall` is present.
    HasCompleteTools,
    /// Zero closed calls, but one or more `incomplete == true` `ToolCall`s are present.
    IncompleteToolsOnly,
    /// No `ToolCall` blocks, but non-empty visible `Text` is present.
    VisibleTextOnly,
    /// Reasoning without any visible answer or tool call.
    ThinkingOnly,
    /// No thinking, visible text or tool calls.
    NoVisibleOutput,
}

/// Pure, side-effect-free routing decision produced from `(StopReason, TurnOutputShape)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteAction {
    /// Abnormal `StopReason` (`Error`/`Aborted`) or protocol violation (`ToolUse` with no closed calls).
    ProtocolError(&'static str),
    /// Strip all tool calls (if any), persist non-empty content, and complete cleanly.
    CompleteStrippingAllTools,
    /// Persist assistant message and complete cleanly (no steer continuation).
    CompleteDirect,
    /// Persist assistant message, check atomic `steer` checkpoint (if turn budget remains), else complete.
    CompleteWithSteerCheckpoint,
    /// Do NOT execute tools; strip incomplete calls, synthesize `[TOOL_NOT_STARTED]` for any closed
    /// calls, append `<tool_call_truncated>`, and continue next turn if turn budget remains.
    RecoverTruncatedTools,
    /// Reasoning model exhausted `max_tokens` during internal `Thinking` before emitting any
    /// visible text or tool call: withdraw the empty-output turn and retry boundedly with an
    /// ephemeral conciseness hint instead of falsely settling as `Completed`.
    RecoverTruncatedThinking,
    RecoverSilentThinkingStop,
    /// Strip any trailing incomplete tool calls, commit assistant, and execute closed tool calls.
    ExecuteTools,
}

/// Pure 8 × 5 `StopReason × TurnOutputShape` routing table (ADR 0001 §2 Decision 4).
pub(crate) fn route_done_message(stop_reason: StopReason, shape: TurnOutputShape) -> RouteAction {
    use TurnOutputShape::*;
    match (stop_reason, shape) {
        (StopReason::Error, _) => RouteAction::ProtocolError(
            "provider@1 returned Done event with abnormal stop_reason `Error`",
        ),
        (StopReason::Interrupted, _) => RouteAction::ProtocolError(
            "provider@1 returned Done event with abnormal stop_reason `Interrupted`",
        ),
        (StopReason::Aborted, _) => RouteAction::ProtocolError(
            "provider@1 returned Done event with abnormal stop_reason `Aborted`",
        ),

        (StopReason::Refusal | StopReason::ContentFilter, _) => {
            RouteAction::CompleteStrippingAllTools
        }

        (StopReason::Length, VisibleTextOnly) => RouteAction::CompleteDirect,
        (StopReason::Length, NoVisibleOutput | ThinkingOnly) => {
            RouteAction::RecoverTruncatedThinking
        }
        (StopReason::Length, HasCompleteTools | IncompleteToolsOnly) => {
            RouteAction::RecoverTruncatedTools
        }

        (StopReason::Stop | StopReason::ToolUse | StopReason::PauseTurn, HasCompleteTools) => {
            RouteAction::ExecuteTools
        }

        (StopReason::ToolUse, IncompleteToolsOnly) => RouteAction::ProtocolError(
            "provider@1 returned StopReason::ToolUse with only incomplete tool calls",
        ),
        (StopReason::ToolUse, VisibleTextOnly | NoVisibleOutput | ThinkingOnly) => {
            RouteAction::ProtocolError(
                "provider@1 returned StopReason::ToolUse with zero tool calls",
            )
        }

        (StopReason::Stop | StopReason::PauseTurn, IncompleteToolsOnly) => {
            RouteAction::RecoverTruncatedTools
        }

        (StopReason::Stop, ThinkingOnly) => RouteAction::RecoverSilentThinkingStop,
        (StopReason::PauseTurn, VisibleTextOnly | NoVisibleOutput | ThinkingOnly) => {
            RouteAction::CompleteDirect
        }
        (StopReason::Stop, VisibleTextOnly | NoVisibleOutput) => {
            RouteAction::CompleteWithSteerCheckpoint
        }
    }
}

pub(crate) fn classify_turn_output_shape(
    msg: &AssistantMessage,
    complete_calls: &[PendingCall],
    incomplete_names: &[String],
) -> TurnOutputShape {
    if !complete_calls.is_empty() {
        TurnOutputShape::HasCompleteTools
    } else if !incomplete_names.is_empty() {
        TurnOutputShape::IncompleteToolsOnly
    } else if msg
        .content
        .iter()
        .any(|b| matches!(b, ContentBlock::Text { text, .. } if !text.trim().is_empty()))
    {
        TurnOutputShape::VisibleTextOnly
    } else if msg
        .content
        .iter()
        .any(|b| matches!(b, ContentBlock::Thinking { .. }))
    {
        TurnOutputShape::ThinkingOnly
    } else {
        TurnOutputShape::NoVisibleOutput
    }
}

pub(crate) fn collect_message_tool_call_ids(msg: &Message, out: &mut HashSet<String>) {
    if let Message::Assistant(asst) = msg {
        for block in &asst.content {
            if let ContentBlock::ToolCall { id, incomplete, .. } = block {
                if !*incomplete && !id.is_empty() {
                    out.insert(id.clone());
                }
            }
        }
    }
}

/// Incremental `O(msg.content.len())` variant reusing an incrementally tracked `existing_ids` set
/// from `SessionJournal` instead of rescanning the full session history on every turn.
pub(crate) fn canonicalize_and_extract_tool_calls_with_used(
    existing_ids: &HashSet<String>,
    turn: u32,
    msg: &mut AssistantMessage,
) -> (Vec<PendingCall>, Vec<String>) {
    let mut turn_ids: HashSet<String> = HashSet::new();
    let mut complete = Vec::new();
    let mut incomplete_names = Vec::new();
    for block in &mut msg.content {
        if let ContentBlock::ToolCall {
            id,
            name,
            arguments,
            parse_error,
            incomplete,
            ..
        } = block
        {
            if *incomplete {
                incomplete_names.push(name.clone());
            } else {
                let idx = complete.len();
                let trimmed = id.trim();
                let canonical_id = if !trimmed.is_empty()
                    && trimmed == id.as_str()
                    && !existing_ids.contains(id.as_str())
                    && turn_ids.insert(id.clone())
                {
                    id.clone()
                } else {
                    let base = if trimmed.is_empty() {
                        format!("call_t{turn}_{idx}")
                    } else {
                        trimmed.to_string()
                    };
                    let unique = allocate_unique_call_id(&base, existing_ids, &mut turn_ids);
                    *id = unique.clone();
                    unique
                };
                complete.push(PendingCall {
                    index: idx,
                    id: canonical_id,
                    name: name.clone(),
                    arguments: arguments.clone(),
                    parse_error: parse_error.clone(),
                });
            }
        }
    }
    (complete, incomplete_names)
}

fn allocate_unique_call_id(
    base: &str,
    existing: &HashSet<String>,
    turn_ids: &mut HashSet<String>,
) -> String {
    if !existing.contains(base) && turn_ids.insert(base.to_string()) {
        return base.to_string();
    }
    let mut counter = 2u32;
    loop {
        let suffix = format!("_{counter}");
        let prefix_len = SYNTHETIC_TOOL_CALL_ID_MAX_LEN.saturating_sub(suffix.len());
        let mut candidate: String = base.chars().take(prefix_len).collect();
        candidate.push_str(&suffix);
        if !existing.contains(&candidate) && turn_ids.insert(candidate.clone()) {
            return candidate;
        }
        counter += 1;
    }
}

pub(crate) fn strip_incomplete_tool_calls(msg: &mut AssistantMessage) {
    msg.content.retain(|b| {
        !matches!(
            b,
            ContentBlock::ToolCall {
                incomplete: true,
                ..
            }
        )
    });
}

pub(crate) fn strip_all_tool_calls(msg: &mut AssistantMessage) {
    msg.content
        .retain(|b| !matches!(b, ContentBlock::ToolCall { .. }));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exhaustive 8 StopReason × 5 TurnOutputShape = 40-cell contract table (ADR 0001 Decision 4).
    #[test]
    fn route_done_message_exhaustive_40_cell_matrix() {
        use RouteAction::*;
        use StopReason::*;
        use TurnOutputShape::*;

        let table: &[(StopReason, TurnOutputShape, RouteAction)] = &[
            (Stop, ThinkingOnly, RecoverSilentThinkingStop),
            (Length, ThinkingOnly, RecoverTruncatedThinking),
            (PauseTurn, ThinkingOnly, CompleteDirect),
            (
                ToolUse,
                ThinkingOnly,
                ProtocolError("provider@1 returned StopReason::ToolUse with zero tool calls"),
            ),
            (Refusal, ThinkingOnly, CompleteStrippingAllTools),
            (ContentFilter, ThinkingOnly, CompleteStrippingAllTools),
            (
                Error,
                ThinkingOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            (
                Aborted,
                ThinkingOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
            // 1. Stop
            (Stop, HasCompleteTools, ExecuteTools),
            (Stop, IncompleteToolsOnly, RecoverTruncatedTools),
            (Stop, VisibleTextOnly, CompleteWithSteerCheckpoint),
            (Stop, NoVisibleOutput, CompleteWithSteerCheckpoint),
            // 2. ToolUse
            (ToolUse, HasCompleteTools, ExecuteTools),
            (
                ToolUse,
                IncompleteToolsOnly,
                ProtocolError(
                    "provider@1 returned StopReason::ToolUse with only incomplete tool calls",
                ),
            ),
            (
                ToolUse,
                VisibleTextOnly,
                ProtocolError("provider@1 returned StopReason::ToolUse with zero tool calls"),
            ),
            (
                ToolUse,
                NoVisibleOutput,
                ProtocolError("provider@1 returned StopReason::ToolUse with zero tool calls"),
            ),
            // 3. Length
            (Length, HasCompleteTools, RecoverTruncatedTools),
            (Length, IncompleteToolsOnly, RecoverTruncatedTools),
            (Length, VisibleTextOnly, CompleteDirect),
            (Length, NoVisibleOutput, RecoverTruncatedThinking),
            // 4. Refusal
            (Refusal, HasCompleteTools, CompleteStrippingAllTools),
            (Refusal, IncompleteToolsOnly, CompleteStrippingAllTools),
            (Refusal, VisibleTextOnly, CompleteStrippingAllTools),
            (Refusal, NoVisibleOutput, CompleteStrippingAllTools),
            // 5. ContentFilter
            (ContentFilter, HasCompleteTools, CompleteStrippingAllTools),
            (
                ContentFilter,
                IncompleteToolsOnly,
                CompleteStrippingAllTools,
            ),
            (ContentFilter, VisibleTextOnly, CompleteStrippingAllTools),
            (ContentFilter, NoVisibleOutput, CompleteStrippingAllTools),
            // 6. PauseTurn
            (PauseTurn, HasCompleteTools, ExecuteTools),
            (PauseTurn, IncompleteToolsOnly, RecoverTruncatedTools),
            (PauseTurn, VisibleTextOnly, CompleteDirect),
            (PauseTurn, NoVisibleOutput, CompleteDirect),
            // 7. Error
            (
                Error,
                HasCompleteTools,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            (
                Error,
                IncompleteToolsOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            (
                Error,
                VisibleTextOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            (
                Error,
                NoVisibleOutput,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            // 8. Aborted
            (
                Aborted,
                HasCompleteTools,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
            (
                Aborted,
                IncompleteToolsOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
            (
                Aborted,
                VisibleTextOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
            (
                Aborted,
                NoVisibleOutput,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
        ];

        assert_eq!(table.len(), 40, "must cover all 8 StopReason × 5 shapes");
        for &(reason, shape, expected) in table {
            assert_eq!(
                route_done_message(reason, shape),
                expected,
                "mismatch for ({reason:?}, {shape:?})"
            );
        }
    }
}
