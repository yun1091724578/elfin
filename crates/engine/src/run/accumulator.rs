//! Lightweight streaming accumulator preserving generated text/thinking/tool deltas across
//! engine-initiated cancellation, wall-time expiration, or premature wire-stream EOF.

use crate::session::Clock;
use elfin_ir::{Api, AssistantMessage, AssistantMessageEvent, ContentBlock, StopReason, Usage};

const MAX_ACCUMULATOR_BLOCKS: usize = 1024;

#[derive(Default)]
pub(crate) struct PartialAccumulator {
    base: Option<AssistantMessage>,
    blocks: Vec<Option<ContentBlock>>,
    saw_block_events: bool,
}

impl PartialAccumulator {
    pub(crate) fn on_event(&mut self, ev: &AssistantMessageEvent) {
        match ev {
            AssistantMessageEvent::Start { partial } => {
                self.base = Some(partial.clone());
            }
            AssistantMessageEvent::Error { partial, .. } => {
                self.base = Some(partial.clone());
                self.blocks.clear();
                self.saw_block_events = false;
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
            AssistantMessageEvent::Done { .. } => {}
        }
    }

    fn on_text_start(&mut self, idx: usize) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            if slot.is_none() {
                *slot = Some(ContentBlock::Text {
                    text: String::new(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                });
            }
        }
    }

    fn on_text_delta(&mut self, idx: usize, delta: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            match slot {
                Some(ContentBlock::Text { text, .. }) => text.push_str(delta),
                _ => {
                    *slot = Some(ContentBlock::Text {
                        text: delta.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    });
                }
            }
        }
    }

    fn on_text_end(&mut self, idx: usize, content: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            match slot {
                Some(ContentBlock::Text { text, .. }) => *text = content.to_string(),
                _ => {
                    *slot = Some(ContentBlock::Text {
                        text: content.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    });
                }
            }
        }
    }

    fn on_thinking_start(&mut self, idx: usize) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            if slot.is_none() {
                *slot = Some(ContentBlock::Thinking {
                    thinking: String::new(),
                    signature: None,
                    item_id: None,
                });
            }
        }
    }

    fn on_thinking_delta(&mut self, idx: usize, delta: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            match slot {
                Some(ContentBlock::Thinking { thinking, .. }) => thinking.push_str(delta),
                _ => {
                    *slot = Some(ContentBlock::Thinking {
                        thinking: delta.to_string(),
                        signature: None,
                        item_id: None,
                    });
                }
            }
        }
    }

    fn on_thinking_end(&mut self, idx: usize, content: &str, signature: Option<&String>) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            *slot = Some(ContentBlock::Thinking {
                thinking: content.to_string(),
                signature: signature.cloned(),
                item_id: None,
            });
        }
    }

    fn on_tool_call_start(&mut self, idx: usize, id: &str, name: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            *slot = Some(ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: serde_json::Value::Null,
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: true,
            });
        }
    }

    fn on_tool_call_delta(
        &mut self,
        idx: usize,
        delta: &str,
        partial_arguments: Option<&serde_json::Value>,
    ) {
        self.saw_block_events = true;
        if let Some(Some(ContentBlock::ToolCall {
            arguments,
            raw_arguments,
            ..
        })) = self.slot_mut(idx)
        {
            raw_arguments.push_str(delta);
            if let Some(pa) = partial_arguments {
                *arguments = pa.clone();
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
        if let Some(slot) = self.slot_mut(idx) {
            *slot = Some(ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: arguments.clone(),
                raw_arguments: raw_arguments.to_string(),
                parse_error: parse_error.cloned(),
                incomplete: false,
            });
        }
    }

    fn slot_mut(&mut self, index: usize) -> Option<&mut Option<ContentBlock>> {
        if index >= MAX_ACCUMULATOR_BLOCKS {
            return None;
        }
        if index >= self.blocks.len() {
            self.blocks.resize(index + 1, None);
        }
        self.blocks.get_mut(index)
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
        let content: Vec<ContentBlock> = self.blocks.iter().flatten().cloned().collect();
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
