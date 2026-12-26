//! Lightweight streaming accumulator preserving generated text/thinking/tool deltas across
//! engine-initiated cancellation, wall-time expiration, or premature wire-stream EOF.

use crate::session::Clock;
use elfin_ir::{Api, AssistantMessage, AssistantMessageEvent, ContentBlock, StopReason, Usage};
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct PartialAccumulator {
    base: Option<AssistantMessage>,
    blocks: BTreeMap<usize, ContentBlock>,
    saw_block_events: bool,
    exposed_answer_text: bool,
    pub(crate) tool_calls_observed: bool,
}

fn blocks_have_visible_answer_text(blocks: &[ContentBlock]) -> bool {
    blocks
        .iter()
        .any(|b| matches!(b, ContentBlock::Text { text, .. } if !text.is_empty()))
}

impl PartialAccumulator {
    pub(crate) fn on_event(&mut self, ev: &AssistantMessageEvent) {
        // A later error snapshot may replace all accumulated content.
        self.tool_calls_observed |= match ev {
            AssistantMessageEvent::ToolCallStart { .. }
            | AssistantMessageEvent::ToolCallDelta { .. }
            | AssistantMessageEvent::ToolCallEnd { .. } => true,
            AssistantMessageEvent::Start { partial }
            | AssistantMessageEvent::Error { partial, .. }
            | AssistantMessageEvent::Done {
                message: partial, ..
            } => partial
                .content
                .iter()
                .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
            _ => false,
        };
        match ev {
            AssistantMessageEvent::Start { partial } => {
                if blocks_have_visible_answer_text(&partial.content) {
                    self.exposed_answer_text = true;
                }
                self.base = Some(partial.clone());
            }
            AssistantMessageEvent::Error { partial, .. } => {
                if blocks_have_visible_answer_text(&partial.content) {
                    self.exposed_answer_text = true;
                }
                self.base = Some(partial.clone());
                if !partial.content.is_empty() {
                    self.blocks.clear();
                    self.saw_block_events = false;
                }
            }
            AssistantMessageEvent::TextStart { content_index } => {
                self.on_text_start(*content_index);
            }
            AssistantMessageEvent::TextDelta {
                content_index,
                delta,
            } => {
                self.on_text_delta(*content_index, delta);
            }
            AssistantMessageEvent::TextEnd {
                content_index,
                content,
            } => {
                self.on_text_end(*content_index, content);
            }
            AssistantMessageEvent::ThinkingStart { content_index } => {
                self.on_thinking_start(*content_index);
            }
            AssistantMessageEvent::ThinkingDelta {
                content_index,
                delta,
            } => {
                self.on_thinking_delta(*content_index, delta);
            }
            AssistantMessageEvent::ThinkingEnd {
                content_index,
                content,
                signature,
            } => {
                self.on_thinking_end(*content_index, content, signature.as_ref());
            }
            AssistantMessageEvent::ToolCallStart {
                content_index,
                id,
                name,
            } => {
                self.on_tool_call_start(*content_index, id, name);
            }
            AssistantMessageEvent::ToolCallDelta {
                content_index,
                delta,
                partial_arguments,
            } => {
                self.on_tool_call_delta(*content_index, delta, partial_arguments.as_ref());
            }
            AssistantMessageEvent::ToolCallEnd {
                content_index,
                id,
                name,
                arguments,
                raw_arguments,
                parse_error,
            } => {
                self.on_tool_call_end(
                    *content_index,
                    id,
                    name,
                    arguments,
                    raw_arguments,
                    parse_error.as_ref(),
                );
            }
            AssistantMessageEvent::Done { message, .. } => {
                if blocks_have_visible_answer_text(&message.content) {
                    self.exposed_answer_text = true;
                }
            }
        }
    }

    /// Monotonic latch: returns `true` once any non-empty visible answer text block has been
    /// streamed or observed in this pass, and is never reset by subsequent empty-partial errors.
    pub(crate) fn has_exposed_answer_text(&self) -> bool {
        self.exposed_answer_text
    }

    fn on_text_start(&mut self, idx: usize) {
        self.saw_block_events = true;
        self.blocks
            .entry(idx)
            .or_insert_with(|| ContentBlock::Text {
                text: String::new(),
                phase: None,
                item_id: None,
                is_refusal: false,
            });
    }

    fn on_text_delta(&mut self, idx: usize, delta: &str) {
        self.saw_block_events = true;
        if !delta.is_empty() {
            self.exposed_answer_text = true;
        }
        match self.blocks.get_mut(&idx) {
            Some(ContentBlock::Text { text, .. }) => text.push_str(delta),
            _ => {
                self.blocks.insert(
                    idx,
                    ContentBlock::Text {
                        text: delta.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                );
            }
        }
    }

    fn on_text_end(&mut self, idx: usize, content: &str) {
        self.saw_block_events = true;
        if !content.is_empty() {
            self.exposed_answer_text = true;
        }
        match self.blocks.get_mut(&idx) {
            Some(ContentBlock::Text { text, .. }) => *text = content.to_string(),
            _ => {
                self.blocks.insert(
                    idx,
                    ContentBlock::Text {
                        text: content.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                );
            }
        }
    }

    fn on_thinking_start(&mut self, idx: usize) {
        self.saw_block_events = true;
        self.blocks
            .entry(idx)
            .or_insert_with(|| ContentBlock::Thinking {
                thinking: String::new(),
                signature: None,
                item_id: None,
                is_summary: false,
            });
    }

    fn on_thinking_delta(&mut self, idx: usize, delta: &str) {
        self.saw_block_events = true;
        match self.blocks.get_mut(&idx) {
            Some(ContentBlock::Thinking { thinking, .. }) => thinking.push_str(delta),
            _ => {
                self.blocks.insert(
                    idx,
                    ContentBlock::Thinking {
                        thinking: delta.to_string(),
                        signature: None,
                        item_id: None,
                        is_summary: false,
                    },
                );
            }
        }
    }

    fn on_thinking_end(&mut self, idx: usize, content: &str, signature: Option<&String>) {
        self.saw_block_events = true;
        self.blocks.insert(
            idx,
            ContentBlock::Thinking {
                thinking: content.to_string(),
                signature: signature.cloned(),
                item_id: None,
                is_summary: false,
            },
        );
    }

    fn on_tool_call_start(&mut self, idx: usize, id: &str, name: &str) {
        self.saw_block_events = true;
        self.blocks.insert(
            idx,
            ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: serde_json::Value::Null,
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: true,
            },
        );
    }

    fn on_tool_call_delta(
        &mut self,
        idx: usize,
        delta: &str,
        partial_arguments: Option<&serde_json::Value>,
    ) {
        self.saw_block_events = true;
        match self.blocks.get_mut(&idx) {
            Some(ContentBlock::ToolCall {
                arguments,
                raw_arguments,
                ..
            }) => {
                raw_arguments.push_str(delta);
                if let Some(pa) = partial_arguments {
                    *arguments = pa.clone();
                }
            }
            _ => {
                self.blocks.insert(
                    idx,
                    ContentBlock::ToolCall {
                        id: String::new(),
                        name: String::new(),
                        arguments: partial_arguments
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        raw_arguments: delta.to_string(),
                        parse_error: None,
                        incomplete: true,
                    },
                );
            }
        }
    }

    fn on_tool_call_end(
        &mut self,
        idx: usize,
        id: &str,
        name: &str,
        arguments: &serde_json::Value,
        raw_arguments: &str,
        parse_error: Option<&String>,
    ) {
        self.saw_block_events = true;
        self.blocks.insert(
            idx,
            ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: arguments.clone(),
                raw_arguments: raw_arguments.to_string(),
                parse_error: parse_error.cloned(),
                incomplete: false,
            },
        );
    }

    /// Count streamed assistant text and thinking characters accumulated so far (used for
    /// `AgentEvent::TurnWithdrawn` when an unpersisted turn is discarded by cancel or steer).
    pub(crate) fn streamed_text_chars(&self) -> usize {
        if !self.saw_block_events {
            return self
                .base
                .as_ref()
                .map_or(0, |m| count_blocks_text_chars(m.content.iter()));
        }
        count_blocks_text_chars(self.blocks.values())
    }

    pub(crate) fn snapshot(
        &self,
        stop_reason: StopReason,
        clock: &dyn Clock,
    ) -> Option<AssistantMessage> {
        if !self.saw_block_events {
            return self.base.clone().map(|mut msg| {
                msg.stop_reason = stop_reason;
                msg
            });
        }
        let content: Vec<ContentBlock> = self.blocks.values().cloned().collect();
        let mut msg = self.base.clone().unwrap_or_else(|| AssistantMessage {
            content: Vec::new(),
            api: Api::OpenAiCompletions,
            provider: String::new(),
            model: String::new(),
            usage: Usage::default(),
            stop_reason,
            error_message: None,
            response_id: None,
            timestamp: clock.now_ms(),
        });
        if !content.is_empty() {
            msg.content = content;
        }
        msg.stop_reason = stop_reason;
        Some(msg)
    }
}

fn count_blocks_text_chars<'a>(blocks: impl Iterator<Item = &'a ContentBlock>) -> usize {
    blocks
        .map(|block| match block {
            ContentBlock::Text { text, .. } => text.chars().count(),
            ContentBlock::Thinking { thinking, .. } => thinking.chars().count(),
            ContentBlock::ToolCall { raw_arguments, .. } => raw_arguments.chars().count(),
            _ => 0,
        })
        .fold(0usize, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SystemClock;
    use serde_json::json;

    #[test]
    fn tool_call_delta_without_prior_start_auto_initializes_slot() {
        let mut acc = PartialAccumulator::default();
        acc.on_event(&AssistantMessageEvent::ToolCallDelta {
            content_index: 0,
            delta: "{\"path\":".to_string(),
            partial_arguments: Some(json!({})),
        });
        acc.on_event(&AssistantMessageEvent::ToolCallDelta {
            content_index: 0,
            delta: "\"a.rs\"}".to_string(),
            partial_arguments: Some(json!({ "path": "a.rs" })),
        });
        let snap = acc.snapshot(StopReason::Aborted, &SystemClock).unwrap();
        assert_eq!(snap.content.len(), 1);
        match &snap.content[0] {
            ContentBlock::ToolCall {
                id,
                name,
                arguments,
                raw_arguments,
                incomplete,
                ..
            } => {
                assert!(id.is_empty());
                assert!(name.is_empty());
                assert_eq!(raw_arguments, "{\"path\":\"a.rs\"}");
                assert_eq!(arguments, &json!({ "path": "a.rs" }));
                assert!(*incomplete);
            }
            other => panic!("expected ToolCall, got {other:?}"),
        }

        acc.on_event(&AssistantMessageEvent::ToolCallEnd {
            content_index: 0,
            id: "call_1".to_string(),
            name: "read_file".to_string(),
            arguments: json!({ "path": "a.rs" }),
            raw_arguments: "{\"path\":\"a.rs\"}".to_string(),
            parse_error: None,
        });
        let finalized = acc.snapshot(StopReason::ToolUse, &SystemClock).unwrap();
        match &finalized.content[0] {
            ContentBlock::ToolCall {
                id,
                name,
                incomplete,
                ..
            } => {
                assert_eq!(id, "call_1");
                assert_eq!(name, "read_file");
                assert!(!incomplete);
            }
            other => panic!("expected finalized ToolCall, got {other:?}"),
        }
    }

    #[test]
    fn accumulator_handles_high_content_indices_above_1024_in_order() {
        let mut acc = PartialAccumulator::default();
        acc.on_event(&AssistantMessageEvent::TextDelta {
            content_index: 2048,
            delta: "high-2048".to_string(),
        });
        acc.on_event(&AssistantMessageEvent::TextDelta {
            content_index: 1024,
            delta: "high-1024".to_string(),
        });
        acc.on_event(&AssistantMessageEvent::ToolCallDelta {
            content_index: 5000,
            delta: "{\"k\":1}".to_string(),
            partial_arguments: Some(json!({ "k": 1 })),
        });
        let snap = acc.snapshot(StopReason::Aborted, &SystemClock).unwrap();
        assert_eq!(snap.content.len(), 3);
        assert!(matches!(
            &snap.content[0],
            ContentBlock::Text { text, .. } if text == "high-1024"
        ));
        assert!(matches!(
            &snap.content[1],
            ContentBlock::Text { text, .. } if text == "high-2048"
        ));
        assert!(matches!(
            &snap.content[2],
            ContentBlock::ToolCall { raw_arguments, .. } if raw_arguments == "{\"k\":1}"
        ));
        assert!(acc.tool_calls_observed);
        assert_eq!(
            acc.streamed_text_chars(),
            "high-1024high-2048{\"k\":1}".len()
        );
    }

    #[test]
    fn accumulator_counts_tool_call_raw_arguments_for_turn_withdrawn() {
        let mut acc = PartialAccumulator::default();
        acc.on_event(&AssistantMessageEvent::ToolCallStart {
            content_index: 0,
            id: "c1".to_string(),
            name: "read_file".to_string(),
        });
        acc.on_event(&AssistantMessageEvent::ToolCallDelta {
            content_index: 0,
            delta: "{\"path\":\"src/lib.rs\"}".to_string(),
            partial_arguments: Some(json!({ "path": "src/lib.rs" })),
        });
        assert_eq!(
            acc.streamed_text_chars(),
            "{\"path\":\"src/lib.rs\"}".chars().count()
        );
    }
}
