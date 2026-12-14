//! Pure, zero-async routing matrix for `Done` assistant messages (ADR 0001 §2 Decision 4 +
//! ADR 0002 §3 `route.rs`):
//! - Canonicalizes empty or colliding `tool_call_id`s in authoritative history before execution;
//! - Maps all `8 StopReason × 3 ToolCallShape` combinations deterministically into [`RouteAction`].

use crate::tools::PendingCall;
use elfin_ir::{AssistantMessage, ContentBlock, Message, StopReason};
use std::collections::HashSet;

const SYNTHETIC_TOOL_CALL_ID_MAX_LEN: usize = 40;

/// Pure routing classification of the tool calls present on a `Done` assistant message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolCallShape {
    /// At least one closed (`incomplete == false`) `ToolCall` is present.
    HasComplete,
    /// Zero closed calls, but one or more `incomplete == true` `ToolCall`s are present.
    IncompleteOnly,
    /// No `ToolCall` blocks at all.
    None,
}

/// Pure, side-effect-free routing decision produced from `(StopReason, ToolCallShape)`.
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
    /// Strip any trailing incomplete tool calls, commit assistant, and execute closed tool calls.
    ExecuteTools,
}

/// Pure 8 × 3 `StopReason × ToolCallShape` routing table (ADR 0001 §2 Decision 4).
pub(crate) fn route_done_message(stop_reason: StopReason, shape: ToolCallShape) -> RouteAction {
    match (stop_reason, shape) {
        (StopReason::Error, _) => RouteAction::ProtocolError(
            "provider@1 returned Done event with abnormal stop_reason `Error`",
        ),
        (StopReason::Aborted, _) => RouteAction::ProtocolError(
            "provider@1 returned Done event with abnormal stop_reason `Aborted`",
        ),

        (StopReason::Refusal | StopReason::ContentFilter, _) => {
            RouteAction::CompleteStrippingAllTools
        }

        (StopReason::Length, ToolCallShape::None) => RouteAction::CompleteDirect,
        (StopReason::Length, ToolCallShape::HasComplete | ToolCallShape::IncompleteOnly) => {
            RouteAction::RecoverTruncatedTools
        }

        (
            StopReason::Stop | StopReason::ToolUse | StopReason::PauseTurn,
            ToolCallShape::HasComplete,
        ) => RouteAction::ExecuteTools,

        (StopReason::ToolUse, ToolCallShape::IncompleteOnly) => RouteAction::ProtocolError(
            "provider@1 returned StopReason::ToolUse with only incomplete tool calls",
        ),
        (StopReason::ToolUse, ToolCallShape::None) => RouteAction::ProtocolError(
            "provider@1 returned StopReason::ToolUse with zero tool calls",
        ),

        (StopReason::Stop | StopReason::PauseTurn, ToolCallShape::IncompleteOnly) => {
            RouteAction::RecoverTruncatedTools
        }

        (StopReason::PauseTurn, ToolCallShape::None) => RouteAction::CompleteDirect,
        (StopReason::Stop, ToolCallShape::None) => RouteAction::CompleteWithSteerCheckpoint,
    }
}

pub(crate) fn classify_tool_call_shape(
    complete_calls: &[PendingCall],
    incomplete_names: &[String],
) -> ToolCallShape {
    if !complete_calls.is_empty() {
        ToolCallShape::HasComplete
    } else if !incomplete_names.is_empty() {
        ToolCallShape::IncompleteOnly
    } else {
        ToolCallShape::None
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

    /// Exhaustive 8 StopReason × 3 ToolCallShape = 24-cell contract table (ADR 0001 Decision 4).
    #[test]
    fn route_done_message_exhaustive_24_cell_matrix() {
        use RouteAction::*;
        use StopReason::*;
        use ToolCallShape::*;

        let table: &[(StopReason, ToolCallShape, RouteAction)] = &[
            // 1. Stop
            (Stop, HasComplete, ExecuteTools),
            (Stop, IncompleteOnly, RecoverTruncatedTools),
            (Stop, None, CompleteWithSteerCheckpoint),
            // 2. ToolUse
            (ToolUse, HasComplete, ExecuteTools),
            (
                ToolUse,
                IncompleteOnly,
                ProtocolError(
                    "provider@1 returned StopReason::ToolUse with only incomplete tool calls",
                ),
            ),
            (
                ToolUse,
                None,
                ProtocolError("provider@1 returned StopReason::ToolUse with zero tool calls"),
            ),
            // 3. Length
            (Length, HasComplete, RecoverTruncatedTools),
            (Length, IncompleteOnly, RecoverTruncatedTools),
            (Length, None, CompleteDirect),
            // 4. Refusal
            (Refusal, HasComplete, CompleteStrippingAllTools),
            (Refusal, IncompleteOnly, CompleteStrippingAllTools),
            (Refusal, None, CompleteStrippingAllTools),
            // 5. ContentFilter
            (ContentFilter, HasComplete, CompleteStrippingAllTools),
            (ContentFilter, IncompleteOnly, CompleteStrippingAllTools),
            (ContentFilter, None, CompleteStrippingAllTools),
            // 6. PauseTurn
            (PauseTurn, HasComplete, ExecuteTools),
            (PauseTurn, IncompleteOnly, RecoverTruncatedTools),
            (PauseTurn, None, CompleteDirect),
            // 7. Error
            (
                Error,
                HasComplete,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            (
                Error,
                IncompleteOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            (
                Error,
                None,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Error`"),
            ),
            // 8. Aborted
            (
                Aborted,
                HasComplete,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
            (
                Aborted,
                IncompleteOnly,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
            (
                Aborted,
                None,
                ProtocolError("provider@1 returned Done event with abnormal stop_reason `Aborted`"),
            ),
        ];

        assert_eq!(table.len(), 24, "must cover all 8 StopReason × 3 shapes");
        for &(reason, shape, expected) in table {
            assert_eq!(
                route_done_message(reason, shape),
                expected,
                "mismatch for ({reason:?}, {shape:?})"
            );
        }
    }
}
