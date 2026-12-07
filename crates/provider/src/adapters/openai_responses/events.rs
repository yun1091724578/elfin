use super::decoder::OpenAiResponsesDecoder;
use crate::adapters::{mark_tool_call_truncated, DecoderSink, SseDecoder};
use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::partial_json::maybe_parse_partial_json;
use crate::sse::SseEvent;
use crate::types::{AssistantMessage, AssistantMessageEvent, ContentBlock, StopReason};
use serde_json::Value;

impl SseDecoder for OpenAiResponsesDecoder {
    fn on_event(&mut self, event: &SseEvent, sink: &mut DecoderSink) -> Result<()> {
        let data = event.data.trim();
        if data.is_empty() || data == "[DONE]" {
            return Ok(());
        }

        let payload: Value = serde_json::from_str(data).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                format!("invalid JSON in OpenAI Responses SSE event: {e}"),
            )
        })?;

        let event_type = payload
            .get("type")
            .and_then(|v| v.as_str())
            .or(event.event.as_deref())
            .unwrap_or("");

        match event_type {
            "response.created" => {
                if let Some(id) = payload.pointer("/response/id").and_then(|v| v.as_str()) {
                    self.message.response_id = Some(id.to_string());
                }
            }
            "response.output_item.added" => {
                let raw_output_index = payload.get("output_index").and_then(|v| v.as_u64());
                let output_index_omitted = raw_output_index.is_none();
                let output_index = raw_output_index
                    .map(|v| v as usize)
                    .unwrap_or_else(|| self.allocate_omitted_output_index());
                let Some(item) = payload.get("item") else {
                    return Ok(());
                };
                match item.get("type").and_then(|v| v.as_str()) {
                    Some("message") => {
                        let phase = item
                            .get("phase")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let item_id = item
                            .get("id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        // Record item metadata; individual content part slots are created per
                        // `(output_index, content_index)` on `content_part.added` or deltas so
                        // mixed `output_text` + `refusal` parts never collide and zero-content
                        // responses stay eligible for `retry_on_empty_response`.
                        self.message_meta.insert(output_index, (phase, item_id));
                    }
                    Some("reasoning") => {
                        let item_id = item
                            .get("id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        self.ensure_thinking_slot(output_index, item_id, false, sink)?;
                    }
                    Some("function_call") => {
                        sink.ensure_block_capacity(self.message.content.len())?;
                        let idx = self.message.content.len();
                        let call_id = item
                            .get("call_id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                item.get("id")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                            })
                            .map(str::to_string)
                            .unwrap_or_else(|| {
                                let preferred =
                                    format!("call_{}", raw_output_index.unwrap_or(0));
                                let used = self.message.content.iter().any(|b| {
                                    matches!(b, ContentBlock::ToolCall { id, .. } if id == &preferred)
                                });
                                if !used {
                                    preferred
                                } else {
                                    format!("call_{idx}")
                                }
                            });
                        let name = item
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let initial_args = item
                            .get("arguments")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("")
                            .to_string();
                        self.message.content.push(ContentBlock::ToolCall {
                            id: call_id.clone(),
                            name: name.clone(),
                            arguments: Value::Null,
                            raw_arguments: initial_args.clone(),
                            parse_error: None,
                            incomplete: true,
                        });
                        self.output_slots.insert(output_index, idx);
                        if output_index_omitted {
                            self.last_omitted_tool_output_index = Some(output_index);
                        }
                        self.started_slots.insert(idx, true);
                        sink.push(AssistantMessageEvent::ToolCallStart {
                            content_index: idx,
                            id: call_id,
                            name,
                        });
                        if !initial_args.is_empty() {
                            let partial = maybe_parse_partial_json(&initial_args, &initial_args);
                            sink.push(AssistantMessageEvent::ToolCallDelta {
                                content_index: idx,
                                delta: initial_args,
                                partial_arguments: partial,
                            });
                        }
                    }
                    _ => {}
                }
            }
            "response.content_part.added" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let raw_content_index = payload.get("content_index").and_then(|v| v.as_u64());
                let content_index_omitted = raw_content_index.is_none();
                let content_index = raw_content_index.unwrap_or(0) as usize;
                let part_type = payload
                    .pointer("/part/type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if content_index_omitted && matches!(part_type, "output_text" | "refusal") {
                    self.close_open_fallback_slots_for_new_part(output_index, content_index, sink);
                }
                match part_type {
                    "output_text" => {
                        let initial = payload
                            .pointer("/part/text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if initial.is_empty() {
                            self.ensure_message_part_slot(
                                output_index,
                                content_index,
                                content_index_omitted,
                                false,
                                false,
                                sink,
                            )?;
                        } else {
                            let idx = self.ensure_message_part_slot(
                                output_index,
                                content_index,
                                content_index_omitted,
                                false,
                                true,
                                sink,
                            )?;
                            if !self.is_slot_closed(idx) {
                                if let Some(ContentBlock::Text { text, .. }) =
                                    self.message.content.get_mut(idx)
                                {
                                    text.push_str(initial);
                                }
                                sink.push(AssistantMessageEvent::TextDelta {
                                    content_index: idx,
                                    delta: initial.to_string(),
                                });
                            }
                        }
                    }
                    "refusal" => {
                        // Only mark `StopReason::Refusal` once actual non-empty refusal content
                        // arrives; an empty placeholder part followed by `response.incomplete`
                        // (`max_output_tokens`) must still surface as empty / truncated rather
                        // than masquerading as a successful refusal.
                        let initial = payload
                            .pointer("/part/refusal")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if initial.is_empty() {
                            self.ensure_message_part_slot(
                                output_index,
                                content_index,
                                content_index_omitted,
                                true,
                                false,
                                sink,
                            )?;
                        } else {
                            let idx = self.ensure_message_part_slot(
                                output_index,
                                content_index,
                                content_index_omitted,
                                true,
                                true,
                                sink,
                            )?;
                            if !self.is_slot_closed(idx) {
                                if let Some(ContentBlock::Text {
                                    text, is_refusal, ..
                                }) = self.message.content.get_mut(idx)
                                {
                                    text.push_str(initial);
                                    *is_refusal = true;
                                }
                                self.message.stop_reason = StopReason::Refusal;
                                sink.push(AssistantMessageEvent::TextDelta {
                                    content_index: idx,
                                    delta: initial.to_string(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            "response.content_part.done" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let raw_content_index = payload.get("content_index").and_then(|v| v.as_u64());
                let content_index_omitted = raw_content_index.is_none();
                let content_index = raw_content_index.unwrap_or(0) as usize;
                let part_type = payload.pointer("/part/type").and_then(|v| v.as_str());
                let want_refusal = match part_type {
                    Some("refusal") => Some(true),
                    Some("output_text") => Some(false),
                    _ => None,
                };
                if part_type == Some("refusal") {
                    if let Some(refusal_text) = payload
                        .pointer("/part/refusal")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        let idx = self.ensure_message_part_slot(
                            output_index,
                            content_index,
                            content_index_omitted,
                            true,
                            true,
                            sink,
                        )?;
                        let is_empty = !self.is_slot_closed(idx)
                            && matches!(
                                self.message.content.get(idx),
                                Some(ContentBlock::Text { text, .. }) if text.is_empty()
                            );
                        if is_empty {
                            if let Some(ContentBlock::Text {
                                text, is_refusal, ..
                            }) = self.message.content.get_mut(idx)
                            {
                                text.push_str(refusal_text);
                                *is_refusal = true;
                            }
                            sink.push(AssistantMessageEvent::TextDelta {
                                content_index: idx,
                                delta: refusal_text.to_string(),
                            });
                        }
                        self.message.stop_reason = StopReason::Refusal;
                    }
                } else if part_type == Some("output_text") {
                    if let Some(part_text) = payload
                        .pointer("/part/text")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        let idx = self.ensure_message_part_slot(
                            output_index,
                            content_index,
                            content_index_omitted,
                            false,
                            true,
                            sink,
                        )?;
                        let is_empty = !self.is_slot_closed(idx)
                            && matches!(
                                self.message.content.get(idx),
                                Some(ContentBlock::Text { text, .. }) if text.is_empty()
                            );
                        if is_empty {
                            if let Some(ContentBlock::Text { text, .. }) =
                                self.message.content.get_mut(idx)
                            {
                                text.push_str(part_text);
                            }
                            sink.push(AssistantMessageEvent::TextDelta {
                                content_index: idx,
                                delta: part_text.to_string(),
                            });
                        }
                    }
                }
                let target_idx = want_refusal
                    .and_then(|wr| {
                        self.split_content_slots
                            .get(&(output_index, content_index, wr))
                            .copied()
                    })
                    .or_else(|| {
                        self.message_content_slots
                            .get(&(output_index, content_index))
                            .copied()
                            .filter(|&idx| !self.is_slot_closed(idx))
                    })
                    .or_else(|| {
                        self.split_content_slots
                            .get(&(output_index, content_index, true))
                            .or_else(|| {
                                self.split_content_slots
                                    .get(&(output_index, content_index, false))
                            })
                            .copied()
                    });
                if let Some(idx) = target_idx {
                    self.close_slot(idx, sink);
                }
            }
            "response.output_text.delta" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let raw_content_index = payload.get("content_index").and_then(|v| v.as_u64());
                let content_index_omitted = raw_content_index.is_none();
                let content_index = raw_content_index.unwrap_or(0) as usize;
                if let Some(delta) = payload.get("delta").and_then(|v| v.as_str()) {
                    if !delta.is_empty() {
                        let idx = self.ensure_message_part_slot(
                            output_index,
                            content_index,
                            content_index_omitted,
                            false,
                            true,
                            sink,
                        )?;
                        if !self.is_slot_closed(idx) {
                            if let Some(ContentBlock::Text { text, .. }) =
                                self.message.content.get_mut(idx)
                            {
                                text.push_str(delta);
                            }
                            sink.push(AssistantMessageEvent::TextDelta {
                                content_index: idx,
                                delta: delta.to_string(),
                            });
                        }
                    }
                }
            }
            "response.output_text.done" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let raw_content_index = payload.get("content_index").and_then(|v| v.as_u64());
                let content_index_omitted = raw_content_index.is_none();
                let content_index = raw_content_index.unwrap_or(0) as usize;
                if let Some(full_text) = payload
                    .get("text")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let idx = self.ensure_message_part_slot(
                        output_index,
                        content_index,
                        content_index_omitted,
                        false,
                        true,
                        sink,
                    )?;
                    let is_empty = !self.is_slot_closed(idx)
                        && matches!(
                            self.message.content.get(idx),
                            Some(ContentBlock::Text { text, .. }) if text.is_empty()
                        );
                    if is_empty {
                        if let Some(ContentBlock::Text { text, .. }) =
                            self.message.content.get_mut(idx)
                        {
                            text.push_str(full_text);
                        }
                        sink.push(AssistantMessageEvent::TextDelta {
                            content_index: idx,
                            delta: full_text.to_string(),
                        });
                    }
                }
            }
            "response.refusal.delta" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let raw_content_index = payload.get("content_index").and_then(|v| v.as_u64());
                let content_index_omitted = raw_content_index.is_none();
                let content_index = raw_content_index.unwrap_or(0) as usize;
                if let Some(delta) = payload.get("delta").and_then(|v| v.as_str()) {
                    if !delta.is_empty() {
                        self.message.stop_reason = StopReason::Refusal;
                        let idx = self.ensure_message_part_slot(
                            output_index,
                            content_index,
                            content_index_omitted,
                            true,
                            true,
                            sink,
                        )?;
                        if !self.is_slot_closed(idx) {
                            if let Some(ContentBlock::Text {
                                text, is_refusal, ..
                            }) = self.message.content.get_mut(idx)
                            {
                                text.push_str(delta);
                                *is_refusal = true;
                            }
                            sink.push(AssistantMessageEvent::TextDelta {
                                content_index: idx,
                                delta: delta.to_string(),
                            });
                        }
                    }
                }
            }
            "response.refusal.done" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let raw_content_index = payload.get("content_index").and_then(|v| v.as_u64());
                let content_index_omitted = raw_content_index.is_none();
                let content_index = raw_content_index.unwrap_or(0) as usize;
                if let Some(refusal_text) = payload
                    .get("refusal")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let idx = self.ensure_message_part_slot(
                        output_index,
                        content_index,
                        content_index_omitted,
                        true,
                        true,
                        sink,
                    )?;
                    let is_empty = !self.is_slot_closed(idx)
                        && matches!(
                            self.message.content.get(idx),
                            Some(ContentBlock::Text { text, .. }) if text.is_empty()
                        );
                    if is_empty {
                        if let Some(ContentBlock::Text {
                            text, is_refusal, ..
                        }) = self.message.content.get_mut(idx)
                        {
                            text.push_str(refusal_text);
                            *is_refusal = true;
                        }
                        sink.push(AssistantMessageEvent::TextDelta {
                            content_index: idx,
                            delta: refusal_text.to_string(),
                        });
                    }
                    self.message.stop_reason = StopReason::Refusal;
                }
            }
            "response.reasoning_summary_text.delta" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let summary_index = payload
                    .get("summary_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                if let Some(delta) = payload.get("delta").and_then(|v| v.as_str()) {
                    if !delta.is_empty() {
                        if let Some(idx) =
                            self.ensure_thinking_slot(output_index, None, true, sink)?
                        {
                            if !self.is_slot_closed(idx) {
                                let switched_summary = self
                                    .reasoning_summary_indices
                                    .get(&output_index)
                                    .copied()
                                    .is_some_and(|prev| prev != summary_index);
                                if let Some(ContentBlock::Thinking { thinking, .. }) =
                                    self.message.content.get_mut(idx)
                                {
                                    let emit_delta = if switched_summary && !thinking.is_empty() {
                                        thinking.push_str("\n\n");
                                        thinking.push_str(delta);
                                        format!("\n\n{delta}")
                                    } else {
                                        thinking.push_str(delta);
                                        delta.to_string()
                                    };
                                    self.reasoning_summary_indices
                                        .insert(output_index, summary_index);
                                    sink.push(AssistantMessageEvent::ThinkingDelta {
                                        content_index: idx,
                                        delta: emit_delta,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            "response.reasoning_summary_text.done" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let summary_index = payload
                    .get("summary_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                if let Some(full_summary) = payload
                    .get("text")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if let Some(idx) = self.ensure_thinking_slot(output_index, None, true, sink)? {
                        if !self.is_slot_closed(idx) {
                            let seen_same_summary =
                                self.reasoning_summary_indices.get(&output_index).copied()
                                    == Some(summary_index);
                            let should_apply = !seen_same_summary
                                || matches!(
                                    self.message.content.get(idx),
                                    Some(ContentBlock::Thinking { thinking, .. }) if thinking.is_empty()
                                );
                            if should_apply {
                                if let Some(ContentBlock::Thinking { thinking, .. }) =
                                    self.message.content.get_mut(idx)
                                {
                                    let emit_delta = if !thinking.is_empty() {
                                        thinking.push_str("\n\n");
                                        thinking.push_str(full_summary);
                                        format!("\n\n{full_summary}")
                                    } else {
                                        thinking.push_str(full_summary);
                                        full_summary.to_string()
                                    };
                                    self.reasoning_summary_indices
                                        .insert(output_index, summary_index);
                                    sink.push(AssistantMessageEvent::ThinkingDelta {
                                        content_index: idx,
                                        delta: emit_delta,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or_else(|| self.resolve_omitted_tool_output_index());
                if let Some(delta) = payload
                    .get("delta")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if let Some(&idx) = self.output_slots.get(&output_index) {
                        if !self.is_slot_closed(idx) {
                            if let Some(ContentBlock::ToolCall { raw_arguments, .. }) =
                                self.message.content.get_mut(idx)
                            {
                                raw_arguments.push_str(delta);
                                let partial = maybe_parse_partial_json(raw_arguments, delta);
                                sink.push(AssistantMessageEvent::ToolCallDelta {
                                    content_index: idx,
                                    delta: delta.to_string(),
                                    partial_arguments: partial,
                                });
                            }
                        }
                    }
                }
            }
            "response.function_call_arguments.done" => {
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or_else(|| self.resolve_omitted_tool_output_index());
                if let Some(full_args) = payload
                    .get("arguments")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if let Some(&idx) = self.output_slots.get(&output_index) {
                        if !self.is_slot_closed(idx) {
                            if let Some(ContentBlock::ToolCall { raw_arguments, .. }) =
                                self.message.content.get_mut(idx)
                            {
                                if raw_arguments.is_empty() {
                                    *raw_arguments = full_args.to_string();
                                    let partial =
                                        maybe_parse_partial_json(raw_arguments, full_args);
                                    sink.push(AssistantMessageEvent::ToolCallDelta {
                                        content_index: idx,
                                        delta: full_args.to_string(),
                                        partial_arguments: partial,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            "response.output_item.done" => {
                let explicit_item_type = payload.pointer("/item/type").and_then(|v| v.as_str());
                let output_index = payload
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or_else(|| match explicit_item_type {
                        Some("function_call") => self.resolve_omitted_tool_output_index(),
                        Some("reasoning") => self
                            .output_slots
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
                            .unwrap_or(0),
                        None if self
                            .last_omitted_tool_output_index
                            .and_then(|oi| self.output_slots.get(&oi).copied())
                            .is_some_and(|idx| !self.is_slot_closed(idx)) =>
                        {
                            self.resolve_omitted_tool_output_index()
                        }
                        _ => 0,
                    });
                let mut msg_part_indices: Vec<usize> = self
                    .message_content_slots
                    .range((output_index, 0)..=(output_index, usize::MAX))
                    .map(|(_, &idx)| idx)
                    .collect();
                // Dispatch strictly on explicit `item.type` when present so omitted `output_index`
                // (defaulting to 0) on a `function_call` / `reasoning` item never collides with an
                // earlier `message` item at `output_index = 0`.
                let is_message_item = match explicit_item_type {
                    Some("message") => true,
                    Some(_) => false,
                    None => {
                        let has_open_output_slot = self
                            .output_slots
                            .get(&output_index)
                            .is_some_and(|&idx| !self.is_slot_closed(idx));
                        let has_open_msg_part = msg_part_indices
                            .iter()
                            .any(|&idx| !self.is_slot_closed(idx));
                        if has_open_output_slot && !has_open_msg_part {
                            false
                        } else {
                            !msg_part_indices.is_empty()
                                || self.message_meta.contains_key(&output_index)
                        }
                    }
                };

                if is_message_item {
                    let done_phase = payload
                        .pointer("/item/phase")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let done_id = payload
                        .pointer("/item/id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let entry = self
                        .message_meta
                        .entry(output_index)
                        .or_insert((None, None));
                    if let Some(p) = done_phase.clone() {
                        entry.0 = Some(p);
                    }
                    if let Some(id) = done_id.clone() {
                        entry.1 = Some(id);
                    }
                    let (final_phase, final_id) = entry.clone();
                    // Fallback: if a proxy emits a complete `message` only in `output_item.done`
                    // without earlier `content_part`/`delta` events, materialize its parts.
                    if msg_part_indices.is_empty() {
                        if let Some(parts) =
                            payload.pointer("/item/content").and_then(|v| v.as_array())
                        {
                            for (ci, part) in parts.iter().enumerate() {
                                match part.get("type").and_then(|v| v.as_str()) {
                                    Some("output_text") => {
                                        if let Some(t) = part
                                            .get("text")
                                            .and_then(|v| v.as_str())
                                            .filter(|s| !s.is_empty())
                                        {
                                            let idx = self.ensure_message_part_slot(
                                                output_index,
                                                ci,
                                                false,
                                                false,
                                                true,
                                                sink,
                                            )?;
                                            if let Some(ContentBlock::Text { text, .. }) =
                                                self.message.content.get_mut(idx)
                                            {
                                                text.push_str(t);
                                            }
                                            sink.push(AssistantMessageEvent::TextDelta {
                                                content_index: idx,
                                                delta: t.to_string(),
                                            });
                                            msg_part_indices.push(idx);
                                        }
                                    }
                                    Some("refusal") => {
                                        if let Some(r) = part
                                            .get("refusal")
                                            .and_then(|v| v.as_str())
                                            .filter(|s| !s.is_empty())
                                        {
                                            let idx = self.ensure_message_part_slot(
                                                output_index,
                                                ci,
                                                false,
                                                true,
                                                true,
                                                sink,
                                            )?;
                                            if let Some(ContentBlock::Text {
                                                text,
                                                is_refusal,
                                                ..
                                            }) = self.message.content.get_mut(idx)
                                            {
                                                text.push_str(r);
                                                *is_refusal = true;
                                            }
                                            self.message.stop_reason = StopReason::Refusal;
                                            sink.push(AssistantMessageEvent::TextDelta {
                                                content_index: idx,
                                                delta: r.to_string(),
                                            });
                                            msg_part_indices.push(idx);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    for idx in msg_part_indices {
                        if let Some(ContentBlock::Text { phase, item_id, .. }) =
                            self.message.content.get_mut(idx)
                        {
                            if let Some(p) = &final_phase {
                                *phase = Some(p.clone());
                            }
                            if let Some(id) = &final_id {
                                *item_id = Some(id.clone());
                            }
                        }
                        self.close_slot(idx, sink);
                    }
                } else {
                    // Fallback: materialize `reasoning` or `function_call` item if upstream sent
                    // `output_item.done` without a preceding `output_item.added`.
                    if !self.output_slots.contains_key(&output_index) {
                        if let Some(item) = payload.get("item") {
                            match explicit_item_type {
                                Some("reasoning") => {
                                    let item_id = item
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string);
                                    self.ensure_thinking_slot(output_index, item_id, false, sink)?;
                                }
                                Some("function_call") => {
                                    sink.ensure_block_capacity(self.message.content.len())?;
                                    let idx = self.message.content.len();
                                    let call_id = item
                                        .get("call_id")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                        .or_else(|| {
                                            item.get("id")
                                                .and_then(|v| v.as_str())
                                                .filter(|s| !s.is_empty())
                                        })
                                        .map(str::to_string)
                                        .unwrap_or_else(|| {
                                            let preferred = format!("call_{output_index}");
                                            let used = self.message.content.iter().any(|b| {
                                                matches!(b, ContentBlock::ToolCall { id, .. } if id == &preferred)
                                            });
                                            if !used {
                                                preferred
                                            } else {
                                                format!("call_{idx}")
                                            }
                                        });
                                    let name = item
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    self.message.content.push(ContentBlock::ToolCall {
                                        id: call_id.clone(),
                                        name: name.clone(),
                                        arguments: Value::Null,
                                        raw_arguments: String::new(),
                                        parse_error: None,
                                        incomplete: true,
                                    });
                                    self.output_slots.insert(output_index, idx);
                                    self.started_slots.insert(idx, true);
                                    sink.push(AssistantMessageEvent::ToolCallStart {
                                        content_index: idx,
                                        id: call_id,
                                        name,
                                    });
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(&idx) = self.output_slots.get(&output_index) {
                        // Capture opaque encrypted_content / item_id / summary / final arguments if present on the done item.
                        if let Some(item) = payload.get("item") {
                            if let Some(ContentBlock::Thinking {
                                thinking,
                                signature,
                                item_id,
                            }) = self.message.content.get_mut(idx)
                            {
                                if let Some(enc) =
                                    item.get("encrypted_content").and_then(|v| v.as_str())
                                {
                                    *signature = Some(enc.to_string());
                                }
                                if let Some(id) = item
                                    .get("id")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                                {
                                    *item_id = Some(id.to_string());
                                }
                                if thinking.is_empty() {
                                    if let Some(summary_arr) =
                                        item.get("summary").and_then(|v| v.as_array())
                                    {
                                        let mut fallback_text = String::new();
                                        for part in summary_arr {
                                            if let Some(t) =
                                                part.get("text").and_then(|v| v.as_str())
                                            {
                                                fallback_text.push_str(t);
                                            }
                                        }
                                        if !fallback_text.is_empty() {
                                            thinking.push_str(&fallback_text);
                                            if !self
                                                .started_slots
                                                .get(&idx)
                                                .copied()
                                                .unwrap_or(false)
                                            {
                                                self.started_slots.insert(idx, true);
                                                sink.push(AssistantMessageEvent::ThinkingStart {
                                                    content_index: idx,
                                                });
                                            }
                                            sink.push(AssistantMessageEvent::ThinkingDelta {
                                                content_index: idx,
                                                delta: fallback_text,
                                            });
                                        }
                                    }
                                }
                            } else if let Some(ContentBlock::ToolCall { raw_arguments, .. }) =
                                self.message.content.get_mut(idx)
                            {
                                if raw_arguments.is_empty() {
                                    if let Some(args) = item
                                        .get("arguments")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                    {
                                        *raw_arguments = args.to_string();
                                        let partial = maybe_parse_partial_json(raw_arguments, args);
                                        sink.push(AssistantMessageEvent::ToolCallDelta {
                                            content_index: idx,
                                            delta: args.to_string(),
                                            partial_arguments: partial,
                                        });
                                    }
                                }
                            }
                        }
                        let item_incomplete =
                            payload.pointer("/item/status").and_then(|v| v.as_str())
                                == Some("incomplete");
                        if item_incomplete
                            && mark_tool_call_truncated(&mut self.message.content, idx)
                        {
                            self.incomplete_tool_slots.insert(idx);
                            return Ok(());
                        }
                        self.close_slot(idx, sink);
                    }
                }
            }
            "response.completed" | "response.incomplete" => {
                self.saw_terminal = true;
                let is_incomplete = event_type == "response.incomplete"
                    || payload.pointer("/response/status").and_then(|v| v.as_str())
                        == Some("incomplete");
                if is_incomplete {
                    self.response_incomplete = true;
                }
                let indices: Vec<usize> = (0..self.message.content.len()).collect();
                for idx in indices {
                    if self.incomplete_tool_slots.contains(&idx) {
                        continue;
                    }
                    // On `response.incomplete`, keep uncompleted tool calls open (never fabricate
                    // `ToolCallEnd`) and mark their incomplete/parse_error state explicitly.
                    // Completed tool calls were already closed on `response.output_item.done`.
                    if is_incomplete
                        && !self.closed_slots.get(&idx).copied().unwrap_or(false)
                        && mark_tool_call_truncated(&mut self.message.content, idx)
                    {
                        self.incomplete_tool_slots.insert(idx);
                        continue;
                    }
                    self.close_slot(idx, sink);
                }
                if let Some(resp) = payload.get("response") {
                    self.apply_usage(resp);
                }
                let has_tool_call = self.message.content.iter().any(|b| {
                    matches!(
                        b,
                        ContentBlock::ToolCall {
                            incomplete: false,
                            ..
                        }
                    )
                });
                if self.message.stop_reason != StopReason::Refusal {
                    self.message.stop_reason = if is_incomplete {
                        match payload
                            .pointer("/response/incomplete_details/reason")
                            .and_then(|v| v.as_str())
                        {
                            Some("max_output_tokens") => StopReason::Length,
                            Some("content_filter") => StopReason::ContentFilter,
                            _ => StopReason::Length,
                        }
                    } else if has_tool_call {
                        StopReason::ToolUse
                    } else {
                        StopReason::Stop
                    };
                }
            }
            "response.cancelled" => {
                if let Some(resp) = payload.get("response") {
                    self.apply_usage(resp);
                }
                return Err(ProviderError::cancelled(
                    "OpenAI Responses stream cancelled by upstream",
                ));
            }
            "response.failed" | "error" => {
                if let Some(resp) = payload.get("response") {
                    self.apply_usage(resp);
                }
                let err_obj = payload
                    .pointer("/response/error")
                    .filter(|v| !v.is_null())
                    .or_else(|| payload.get("error").filter(|v| !v.is_null()))
                    .unwrap_or(&payload);
                return Err(ProviderError::from_sse_error_object(
                    err_obj,
                    "OpenAI Responses stream failed",
                ));
            }
            _ => {
                // Tolerate unknown forward-compatible event types.
            }
        }

        Ok(())
    }

    fn on_eof(&mut self, sink: &mut DecoderSink) -> Result<()> {
        let indices: Vec<usize> = (0..self.message.content.len()).collect();
        for idx in indices {
            if self.incomplete_tool_slots.contains(&idx)
                || (self.response_incomplete
                    && matches!(
                        self.message.content.get(idx),
                        Some(ContentBlock::ToolCall { .. })
                    ))
            {
                continue;
            }
            self.close_slot(idx, sink);
        }
        Ok(())
    }

    fn is_done(&self) -> bool {
        self.saw_terminal
    }

    fn accumulated_bytes(&self) -> usize {
        let meta_bytes: usize = self
            .message_meta
            .values()
            .map(|(phase, item_id)| {
                phase
                    .as_ref()
                    .map_or(0, String::len)
                    .saturating_add(item_id.as_ref().map_or(0, String::len))
                    .saturating_add(64)
            })
            .fold(0usize, usize::saturating_add);
        crate::adapters::message_content_bytes(&self.message).saturating_add(meta_bytes)
    }

    fn block_count(&self) -> usize {
        self.message.content.len().max(self.message_meta.len())
    }

    fn partial_message(&self) -> AssistantMessage {
        self.message.clone()
    }

    fn finish(self: Box<Self>) -> (AssistantMessage, bool) {
        (self.message, self.saw_terminal)
    }
}
