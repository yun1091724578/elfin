use crate::adapters::common::DecoderSink;
use crate::error::Result;
use crate::partial_json::parse_final_tool_args;
use crate::types::{AssistantMessage, AssistantMessageEvent, ContentBlock, Model};
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) struct OpenAiResponsesDecoder {
    pub(crate) model: Model,
    pub(crate) message: AssistantMessage,
    /// Maps non-message Responses `output_index` (`reasoning`, `function_call`) -> `message.content` index.
    pub(crate) output_slots: BTreeMap<usize, usize>,
    /// Per-message output item metadata (`output_index` -> `(phase, item_id)`).
    pub(crate) message_meta: BTreeMap<usize, (Option<String>, Option<String>)>,
    /// Maps message `(output_index, content_index)` -> `message.content` index so multiple
    /// parts (`output_text`, `refusal`) inside one output item never overwrite each other.
    pub(crate) message_content_slots: BTreeMap<(usize, usize), usize>,
    /// Tracks split fallback slots when a compatible endpoint omits `content_index` and collides
    /// on `(output_index, content_index)` with a different part kind (`output_text` vs `refusal`),
    /// ensuring consecutive deltas of the split kind append into the same slot.
    pub(crate) split_content_slots: BTreeMap<(usize, usize, bool), usize>,
    /// Track which content indices have emitted their `*Start` event.
    pub(crate) started_slots: BTreeMap<usize, bool>,
    /// Track which content indices have emitted their `*End` event.
    pub(crate) closed_slots: BTreeMap<usize, bool>,
    /// Tool-call content indices explicitly marked `status: "incomplete"` on `output_item.done`.
    /// Must never be closed or emit `ToolCallEnd` on a subsequent `response.completed` or EOF.
    pub(crate) incomplete_tool_slots: std::collections::BTreeSet<usize>,
    /// Locks each reasoning `output_index` to the first non-empty stream kind (`true` = raw
    /// `reasoning_text`, `false` = `reasoning_summary_text`) so servers streaming both never
    /// concatenate/duplicate both into a single merged `Thinking` block.
    pub(crate) reasoning_stream_kind: BTreeMap<usize, bool>,
    /// Tracks the last emitted `part_index` per `output_index` within its locked stream kind so
    /// switching between parts inserts a clean `\n\n` separator.
    pub(crate) reasoning_last_part: BTreeMap<usize, usize>,
    /// Tracks `(output_index, part_index)` segments within the locked stream kind that already
    /// received streamed deltas or done text so `.done` never duplicates streamed deltas.
    pub(crate) reasoning_seen_parts: std::collections::BTreeSet<(usize, usize)>,
    pub(crate) active_reasoning_output_index: Option<usize>,
    pub(crate) last_omitted_tool_output_index: Option<usize>,
    pub(crate) saw_terminal: bool,
    pub(crate) response_incomplete: bool,
}

impl OpenAiResponsesDecoder {
    pub(crate) fn new(model: &Model) -> Self {
        Self {
            message: AssistantMessage::empty_for(model),
            model: model.clone(),
            output_slots: BTreeMap::new(),
            message_meta: BTreeMap::new(),
            message_content_slots: BTreeMap::new(),
            split_content_slots: BTreeMap::new(),
            started_slots: BTreeMap::new(),
            closed_slots: BTreeMap::new(),
            incomplete_tool_slots: std::collections::BTreeSet::new(),
            reasoning_stream_kind: BTreeMap::new(),
            reasoning_last_part: BTreeMap::new(),
            reasoning_seen_parts: std::collections::BTreeSet::new(),
            active_reasoning_output_index: None,
            last_omitted_tool_output_index: None,
            saw_terminal: false,
            response_incomplete: false,
        }
    }

    fn is_output_index_in_use(&self, output_index: usize) -> bool {
        self.output_slots.contains_key(&output_index)
            || self.message_meta.contains_key(&output_index)
            || self
                .message_content_slots
                .range((output_index, 0)..=(output_index, usize::MAX))
                .next()
                .is_some()
    }

    pub(crate) fn allocate_omitted_output_index(&self) -> usize {
        if !self.is_output_index_in_use(0) {
            return 0;
        }
        let max_out = self
            .output_slots
            .keys()
            .copied()
            .chain(self.message_meta.keys().copied())
            .chain(self.message_content_slots.keys().map(|(oi, _)| *oi))
            .max()
            .unwrap_or(0);
        max_out.saturating_add(1)
    }

    pub(crate) fn resolve_omitted_reasoning_output_index(&self) -> usize {
        if let Some(oi) = self.active_reasoning_output_index {
            if let Some(&idx) = self.output_slots.get(&oi) {
                if !self.is_slot_closed(idx)
                    && matches!(
                        self.message.content.get(idx),
                        Some(ContentBlock::Thinking { .. })
                    )
                {
                    return oi;
                }
            }
        }
        self.output_slots
            .iter()
            .rev()
            .find(|(_, &idx)| {
                !self.is_slot_closed(idx)
                    && matches!(
                        self.message.content.get(idx),
                        Some(ContentBlock::Thinking { .. })
                    )
            })
            .map(|(&oi, _)| oi)
            .unwrap_or_else(|| self.allocate_omitted_output_index())
    }

    pub(crate) fn resolve_omitted_tool_output_index(&self) -> usize {
        if let Some(oi) = self.last_omitted_tool_output_index {
            if let Some(&idx) = self.output_slots.get(&oi) {
                if !self.is_slot_closed(idx)
                    && matches!(
                        self.message.content.get(idx),
                        Some(ContentBlock::ToolCall { .. })
                    )
                {
                    return oi;
                }
            }
        }
        self.output_slots
            .iter()
            .rev()
            .find(|(_, &idx)| {
                !self.is_slot_closed(idx)
                    && matches!(
                        self.message.content.get(idx),
                        Some(ContentBlock::ToolCall { .. })
                    )
            })
            .map(|(&oi, _)| oi)
            .unwrap_or_else(|| self.allocate_omitted_output_index())
    }

    pub(crate) fn is_slot_closed(&self, content_idx: usize) -> bool {
        self.closed_slots
            .get(&content_idx)
            .copied()
            .unwrap_or(false)
    }

    fn is_slot_active_with_content(&self, content_idx: usize) -> bool {
        if self.is_slot_closed(content_idx) {
            return false;
        }
        if self
            .started_slots
            .get(&content_idx)
            .copied()
            .unwrap_or(false)
        {
            return true;
        }
        matches!(
            self.message.content.get(content_idx),
            Some(ContentBlock::Text { text, .. }) if !text.is_empty()
        )
    }

    pub(crate) fn close_open_fallback_slots_for_new_part(
        &mut self,
        output_index: usize,
        content_index: usize,
        sink: &mut DecoderSink,
    ) {
        let mut to_close = Vec::new();
        for want_refusal in [false, true] {
            if let Some(&idx) =
                self.split_content_slots
                    .get(&(output_index, content_index, want_refusal))
            {
                if self.is_slot_active_with_content(idx) {
                    to_close.push(idx);
                }
            }
        }
        if let Some(&idx) = self
            .message_content_slots
            .get(&(output_index, content_index))
        {
            if self.is_slot_active_with_content(idx) && !to_close.contains(&idx) {
                to_close.push(idx);
            }
        }
        for idx in to_close {
            self.close_slot(idx, sink);
        }
    }

    pub(crate) fn ensure_message_part_slot(
        &mut self,
        output_index: usize,
        content_index: usize,
        content_index_omitted: bool,
        want_refusal: bool,
        emit_start: bool,
        sink: &mut DecoderSink,
    ) -> Result<usize> {
        let (meta_phase, meta_id) = self
            .message_meta
            .get(&output_index)
            .cloned()
            .unwrap_or((None, None));
        let key = (output_index, content_index);

        let idx = if let Some(&existing_idx) = self.message_content_slots.get(&key) {
            let existing_closed = self.is_slot_closed(existing_idx);
            let needs_type_split = matches!(
                self.message.content.get(existing_idx),
                Some(ContentBlock::Text {
                    text,
                    is_refusal,
                    ..
                }) if *is_refusal != want_refusal && !text.is_empty()
            );
            let needs_split = needs_type_split || (content_index_omitted && existing_closed);
            if needs_split {
                let split_key = (output_index, content_index, want_refusal);
                if let Some(&split_idx) = self
                    .split_content_slots
                    .get(&split_key)
                    .filter(|&&idx| !self.is_slot_closed(idx))
                {
                    if let Some(ContentBlock::Text { phase, item_id, .. }) =
                        self.message.content.get_mut(split_idx)
                    {
                        if phase.is_none() {
                            *phase = meta_phase;
                        }
                        if item_id.is_none() {
                            *item_id = meta_id;
                        }
                    }
                    split_idx
                } else {
                    let next_part_idx = self
                        .message_content_slots
                        .range((output_index, 0)..=(output_index, usize::MAX))
                        .map(|((_, ci), _)| *ci)
                        .max()
                        .and_then(|m| m.checked_add(1))
                        .or_else(|| content_index.checked_add(1))
                        .filter(|&cand| {
                            !self
                                .message_content_slots
                                .contains_key(&(output_index, cand))
                        })
                        .unwrap_or_else(|| {
                            (0usize..)
                                .find(|&cand| {
                                    !self
                                        .message_content_slots
                                        .contains_key(&(output_index, cand))
                                })
                                .unwrap_or(usize::MAX)
                        });
                    sink.ensure_block_capacity(self.message.content.len())?;
                    let idx = self.message.content.len();
                    self.message.content.push(ContentBlock::Text {
                        text: String::new(),
                        phase: meta_phase,
                        item_id: meta_id,
                        is_refusal: want_refusal,
                    });
                    self.message_content_slots
                        .insert((output_index, next_part_idx), idx);
                    self.split_content_slots.insert(split_key, idx);
                    idx
                }
            } else {
                if !self.is_slot_closed(existing_idx) {
                    if let Some(ContentBlock::Text {
                        text,
                        phase,
                        item_id,
                        is_refusal,
                    }) = self.message.content.get_mut(existing_idx)
                    {
                        if phase.is_none() {
                            *phase = meta_phase;
                        }
                        if item_id.is_none() {
                            *item_id = meta_id;
                        }
                        if text.is_empty() {
                            *is_refusal = want_refusal;
                        } else if want_refusal {
                            *is_refusal = true;
                        }
                    }
                }
                existing_idx
            }
        } else {
            sink.ensure_block_capacity(self.message.content.len())?;
            let idx = self.message.content.len();
            self.message.content.push(ContentBlock::Text {
                text: String::new(),
                phase: meta_phase,
                item_id: meta_id,
                is_refusal: want_refusal,
            });
            self.message_content_slots.insert(key, idx);
            idx
        };

        if emit_start
            && !self.is_slot_closed(idx)
            && !self.started_slots.get(&idx).copied().unwrap_or(false)
        {
            self.started_slots.insert(idx, true);
            sink.push(AssistantMessageEvent::TextStart { content_index: idx });
        }
        Ok(idx)
    }

    pub(crate) fn ensure_thinking_slot(
        &mut self,
        output_index: usize,
        item_id: Option<String>,
        emit_start: bool,
        sink: &mut DecoderSink,
    ) -> Result<Option<usize>> {
        let idx = if let Some(&idx) = self.output_slots.get(&output_index) {
            if !matches!(
                self.message.content.get(idx),
                Some(ContentBlock::Thinking { .. })
            ) {
                return Ok(None);
            }
            idx
        } else {
            sink.ensure_block_capacity(self.message.content.len())?;
            let idx = self.message.content.len();
            self.message.content.push(ContentBlock::Thinking {
                thinking: String::new(),
                signature: None,
                item_id,
                is_summary: false,
            });
            self.output_slots.insert(output_index, idx);
            idx
        };
        if !self.is_slot_closed(idx) {
            self.active_reasoning_output_index = Some(output_index);
        }
        if emit_start
            && !self.is_slot_closed(idx)
            && !self.started_slots.get(&idx).copied().unwrap_or(false)
        {
            self.started_slots.insert(idx, true);
            sink.push(AssistantMessageEvent::ThinkingStart { content_index: idx });
        }
        Ok(Some(idx))
    }

    pub(crate) fn apply_reasoning_text_delta(
        &mut self,
        output_index: usize,
        is_raw: bool,
        part_index: usize,
        delta: &str,
        sink: &mut DecoderSink,
    ) -> Result<()> {
        if delta.is_empty() {
            return Ok(());
        }
        let Some(idx) = self.ensure_thinking_slot(output_index, None, true, sink)? else {
            return Ok(());
        };
        if self.is_slot_closed(idx) {
            return Ok(());
        }
        if let Some(&locked_raw) = self.reasoning_stream_kind.get(&output_index) {
            if locked_raw != is_raw {
                return Ok(());
            }
        }
        let switched_part = self
            .reasoning_last_part
            .get(&output_index)
            .copied()
            .is_some_and(|prev| prev != part_index);
        if let Some(ContentBlock::Thinking {
            thinking,
            is_summary,
            ..
        }) = self.message.content.get_mut(idx)
        {
            *is_summary = !is_raw;
            let emit_delta = if switched_part && !thinking.is_empty() {
                thinking.push_str("\n\n");
                thinking.push_str(delta);
                format!("\n\n{delta}")
            } else {
                thinking.push_str(delta);
                delta.to_string()
            };
            self.reasoning_stream_kind.insert(output_index, is_raw);
            self.reasoning_last_part.insert(output_index, part_index);
            self.reasoning_seen_parts.insert((output_index, part_index));
            sink.push(AssistantMessageEvent::ThinkingDelta {
                content_index: idx,
                delta: emit_delta,
            });
        }
        Ok(())
    }

    pub(crate) fn apply_reasoning_text_done(
        &mut self,
        output_index: usize,
        is_raw: bool,
        part_index: usize,
        full_text: &str,
        sink: &mut DecoderSink,
    ) -> Result<()> {
        if full_text.is_empty() {
            return Ok(());
        }
        let Some(idx) = self.ensure_thinking_slot(output_index, None, true, sink)? else {
            return Ok(());
        };
        if self.is_slot_closed(idx) {
            return Ok(());
        }
        if let Some(&locked_raw) = self.reasoning_stream_kind.get(&output_index) {
            if locked_raw != is_raw {
                return Ok(());
            }
        }
        let seen_same_part = self
            .reasoning_seen_parts
            .contains(&(output_index, part_index));
        let should_apply = !seen_same_part
            || matches!(
                self.message.content.get(idx),
                Some(ContentBlock::Thinking { thinking, .. }) if thinking.is_empty()
            );
        if should_apply {
            if let Some(ContentBlock::Thinking {
                thinking,
                is_summary,
                ..
            }) = self.message.content.get_mut(idx)
            {
                *is_summary = !is_raw;
                let emit_delta = if !thinking.is_empty() {
                    thinking.push_str("\n\n");
                    thinking.push_str(full_text);
                    format!("\n\n{full_text}")
                } else {
                    thinking.push_str(full_text);
                    full_text.to_string()
                };
                self.reasoning_stream_kind.insert(output_index, is_raw);
                self.reasoning_last_part.insert(output_index, part_index);
                self.reasoning_seen_parts.insert((output_index, part_index));
                sink.push(AssistantMessageEvent::ThinkingDelta {
                    content_index: idx,
                    delta: emit_delta,
                });
            }
        }
        Ok(())
    }

    pub(crate) fn close_slot(&mut self, content_idx: usize, sink: &mut DecoderSink) {
        if self.is_slot_closed(content_idx) {
            return;
        }
        self.closed_slots.insert(content_idx, true);
        // Once a fallback split slot is closed, evict it so any subsequent independent part
        // (e.g. a second refusal on an omitted-`content_index` stream) allocates a fresh slot
        // instead of emitting `TextDelta` after `TextEnd`.
        self.split_content_slots
            .retain(|_, idx| *idx != content_idx);
        if self
            .active_reasoning_output_index
            .and_then(|oi| self.output_slots.get(&oi).copied())
            == Some(content_idx)
        {
            self.active_reasoning_output_index = None;
        }
        let was_started = self
            .started_slots
            .get(&content_idx)
            .copied()
            .unwrap_or(false);
        match self.message.content.get_mut(content_idx) {
            Some(ContentBlock::Text { text, .. }) => {
                if was_started || !text.is_empty() {
                    if !was_started {
                        self.started_slots.insert(content_idx, true);
                        sink.push(AssistantMessageEvent::TextStart {
                            content_index: content_idx,
                        });
                    }
                    sink.push(AssistantMessageEvent::TextEnd {
                        content_index: content_idx,
                        content: text.clone(),
                    });
                }
            }
            Some(ContentBlock::Thinking {
                thinking,
                signature,
                ..
            }) => {
                if was_started || !thinking.is_empty() || signature.is_some() {
                    if !was_started {
                        self.started_slots.insert(content_idx, true);
                        sink.push(AssistantMessageEvent::ThinkingStart {
                            content_index: content_idx,
                        });
                    }
                    sink.push(AssistantMessageEvent::ThinkingEnd {
                        content_index: content_idx,
                        content: thinking.clone(),
                        signature: signature.clone(),
                    });
                }
            }
            Some(ContentBlock::ToolCall {
                id,
                name,
                arguments,
                raw_arguments,
                parse_error,
                incomplete,
            }) => {
                let (parsed, err) = parse_final_tool_args(raw_arguments);
                *arguments = parsed.clone();
                *parse_error = err.clone();
                *incomplete = false;
                sink.push(AssistantMessageEvent::ToolCallEnd {
                    content_index: content_idx,
                    id: id.clone(),
                    name: name.clone(),
                    arguments: parsed,
                    raw_arguments: raw_arguments.clone(),
                    parse_error: err,
                });
            }
            _ => {}
        }
    }

    pub(crate) fn apply_usage(&mut self, resp: &Value) {
        let Some(usage) = resp.get("usage").filter(|u| u.is_object()) else {
            return;
        };
        let input_tokens = usage
            .get("input_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = usage
            .get("output_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cached = usage
            .pointer("/input_tokens_details/cached_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        self.message.usage.input = input_tokens.saturating_sub(cached);
        self.message.usage.cache_read = cached;
        self.message.usage.output = output_tokens;
        self.message.usage.total_tokens = usage
            .get("total_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| input_tokens.saturating_add(output_tokens));
        self.message.usage.compute_cost(&self.model.cost);
    }
}
