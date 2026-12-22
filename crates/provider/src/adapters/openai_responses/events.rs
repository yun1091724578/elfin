use super::decoder::OpenAiResponsesDecoder;
use crate::adapters::common::{mark_tool_call_truncated, DecoderSink, SseDecoder};
use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::partial_json::maybe_parse_partial_json;
use crate::sse::SseEvent;
use crate::types::{AssistantMessage, AssistantMessageEvent, ContentBlock, StopReason};
use serde_json::Value;

#[derive(Clone, Copy)]
struct PartCoords {
    output_index: usize,
    content_index: usize,
    content_index_omitted: bool,
}

fn parse_part_coords(payload: &Value) -> PartCoords {
    let output_index = payload
        .get("output_index")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let raw_content_index = payload.get("content_index").and_then(Value::as_u64);
    PartCoords {
        output_index,
        content_index: raw_content_index.unwrap_or(0) as usize,
        content_index_omitted: raw_content_index.is_none(),
    }
}

fn push_message_text_delta(
    dec: &mut OpenAiResponsesDecoder,
    coords: PartCoords,
    is_refusal: bool,
    only_if_empty: bool,
    delta: &str,
    sink: &mut DecoderSink,
) -> Result<usize> {
    let idx = dec.ensure_message_part_slot(
        coords.output_index,
        coords.content_index,
        coords.content_index_omitted,
        is_refusal,
        true,
        sink,
    )?;
    if !dec.is_slot_closed(idx) {
        let should_append = !only_if_empty
            || matches!(
                dec.message.content.get(idx),
                Some(ContentBlock::Text { text, .. }) if text.is_empty()
            );
        if should_append {
            if let Some(ContentBlock::Text {
                text,
                is_refusal: slot_refusal,
                ..
            }) = dec.message.content.get_mut(idx)
            {
                text.push_str(delta);
                if is_refusal {
                    *slot_refusal = true;
                }
            }
            sink.push(AssistantMessageEvent::TextDelta {
                content_index: idx,
                delta: delta.to_string(),
            });
        }
    }
    if is_refusal {
        dec.message.stop_reason = StopReason::Refusal;
    }
    Ok(idx)
}

fn open_function_call_slot(
    dec: &mut OpenAiResponsesDecoder,
    item: &Value,
    output_index: usize,
    fallback_id_index: usize,
    output_index_omitted: bool,
    emit_initial_args: bool,
    sink: &mut DecoderSink,
) -> Result<usize> {
    sink.ensure_block_capacity(dec.message.content.len())?;
    let idx = dec.message.content.len();
    let call_id =
        item.get("call_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                item.get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| {
                let preferred = format!("call_{fallback_id_index}");
                let used =
                    dec.message.content.iter().any(
                        |b| matches!(b, ContentBlock::ToolCall { id, .. } if id == &preferred),
                    );
                if !used {
                    preferred
                } else {
                    format!("call_{idx}")
                }
            });
    let name = item
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let initial_args = if emit_initial_args {
        item.get("arguments")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };
    dec.message.content.push(ContentBlock::ToolCall {
        id: call_id.clone(),
        name: name.clone(),
        arguments: Value::Null,
        raw_arguments: initial_args.clone(),
        parse_error: None,
        incomplete: true,
    });
    dec.output_slots.insert(output_index, idx);
    if output_index_omitted {
        dec.last_omitted_tool_output_index = Some(output_index);
    }
    dec.started_slots.insert(idx, true);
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
    Ok(idx)
}

fn handle_output_item_added(
    dec: &mut OpenAiResponsesDecoder,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    let raw_output_index = payload.get("output_index").and_then(Value::as_u64);
    let output_index_omitted = raw_output_index.is_none();
    let output_index = raw_output_index
        .map(|v| v as usize)
        .unwrap_or_else(|| dec.allocate_omitted_output_index());
    let Some(item) = payload.get("item") else {
        return Ok(());
    };
    match item.get("type").and_then(Value::as_str) {
        Some("message") => {
            let phase = item
                .get("phase")
                .and_then(Value::as_str)
                .map(str::to_string);
            let item_id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            dec.message_meta.insert(output_index, (phase, item_id));
        }
        Some("reasoning") => {
            let item_id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            dec.ensure_thinking_slot(output_index, item_id, false, sink)?;
        }
        Some("function_call") => {
            let fallback_id_index = raw_output_index.unwrap_or(0) as usize;
            let _ = open_function_call_slot(
                dec,
                item,
                output_index,
                fallback_id_index,
                output_index_omitted,
                true,
                sink,
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn handle_content_part_added(
    dec: &mut OpenAiResponsesDecoder,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    let coords = parse_part_coords(payload);
    let part_type = payload
        .pointer("/part/type")
        .and_then(Value::as_str)
        .unwrap_or("");
    if coords.content_index_omitted && matches!(part_type, "output_text" | "refusal") {
        dec.close_open_fallback_slots_for_new_part(coords.output_index, coords.content_index, sink);
    }
    let (is_refusal, initial) = match part_type {
        "output_text" => (
            false,
            payload
                .pointer("/part/text")
                .and_then(Value::as_str)
                .unwrap_or(""),
        ),
        "refusal" => (
            true,
            payload
                .pointer("/part/refusal")
                .and_then(Value::as_str)
                .unwrap_or(""),
        ),
        _ => return Ok(()),
    };
    if initial.is_empty() {
        dec.ensure_message_part_slot(
            coords.output_index,
            coords.content_index,
            coords.content_index_omitted,
            is_refusal,
            false,
            sink,
        )?;
    } else {
        let _ = push_message_text_delta(dec, coords, is_refusal, false, initial, sink)?;
    }
    Ok(())
}

fn handle_content_part_done(
    dec: &mut OpenAiResponsesDecoder,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    let coords = parse_part_coords(payload);
    let part_type = payload.pointer("/part/type").and_then(Value::as_str);
    let want_refusal = match part_type {
        Some("refusal") => Some(true),
        Some("output_text") => Some(false),
        _ => None,
    };
    if let Some(is_refusal) = want_refusal {
        let ptr = if is_refusal {
            "/part/refusal"
        } else {
            "/part/text"
        };
        if let Some(text) = payload
            .pointer(ptr)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let _ = push_message_text_delta(dec, coords, is_refusal, true, text, sink)?;
        }
    }
    let target_idx = want_refusal
        .and_then(|wr| {
            dec.split_content_slots
                .get(&(coords.output_index, coords.content_index, wr))
                .copied()
        })
        .or_else(|| {
            dec.message_content_slots
                .get(&(coords.output_index, coords.content_index))
                .copied()
                .filter(|&idx| !dec.is_slot_closed(idx))
        })
        .or_else(|| {
            dec.split_content_slots
                .get(&(coords.output_index, coords.content_index, true))
                .or_else(|| {
                    dec.split_content_slots
                        .get(&(coords.output_index, coords.content_index, false))
                })
                .copied()
        });
    if let Some(idx) = target_idx {
        dec.close_slot(idx, sink);
    }
    Ok(())
}

fn handle_text_or_refusal_event(
    dec: &mut OpenAiResponsesDecoder,
    event_type: &str,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    let coords = parse_part_coords(payload);
    let (is_refusal, only_if_empty, field) = match event_type {
        "response.output_text.delta" => (false, false, "delta"),
        "response.output_text.done" => (false, true, "text"),
        "response.refusal.delta" => (true, false, "delta"),
        "response.refusal.done" => (true, true, "refusal"),
        _ => return Ok(()),
    };
    if let Some(text) = payload
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = push_message_text_delta(dec, coords, is_refusal, only_if_empty, text, sink)?;
    }
    Ok(())
}

fn handle_reasoning_text_event(
    dec: &mut OpenAiResponsesDecoder,
    event_type: &str,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    let is_raw = matches!(
        event_type,
        "response.reasoning_text.delta" | "response.reasoning_text.done"
    );
    let is_done = event_type.ends_with(".done");
    let output_index = payload
        .get("output_index")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or_else(|| dec.resolve_omitted_reasoning_output_index());
    let part_field = if is_raw {
        "content_index"
    } else {
        "summary_index"
    };
    let part_index = payload.get(part_field).and_then(Value::as_u64).unwrap_or(0) as usize;
    if is_done {
        if let Some(full_text) = payload.get("text").and_then(Value::as_str) {
            dec.apply_reasoning_text_done(output_index, is_raw, part_index, full_text, sink)?;
        }
    } else if let Some(delta) = payload.get("delta").and_then(Value::as_str) {
        dec.apply_reasoning_text_delta(output_index, is_raw, part_index, delta, sink)?;
    }
    Ok(())
}

fn handle_function_call_args_event(
    dec: &mut OpenAiResponsesDecoder,
    is_done: bool,
    payload: &Value,
    sink: &mut DecoderSink,
) {
    let output_index = payload
        .get("output_index")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or_else(|| dec.resolve_omitted_tool_output_index());
    let field = if is_done { "arguments" } else { "delta" };
    let Some(chunk) = payload
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let Some(&idx) = dec.output_slots.get(&output_index) else {
        return;
    };
    if dec.is_slot_closed(idx) {
        return;
    }
    if let Some(ContentBlock::ToolCall { raw_arguments, .. }) = dec.message.content.get_mut(idx) {
        if is_done && !raw_arguments.is_empty() {
            return;
        }
        raw_arguments.push_str(chunk);
        let partial = maybe_parse_partial_json(raw_arguments, chunk);
        sink.push(AssistantMessageEvent::ToolCallDelta {
            content_index: idx,
            delta: chunk.to_string(),
            partial_arguments: partial,
        });
    }
}

fn finalize_message_output_item_done(
    dec: &mut OpenAiResponsesDecoder,
    output_index: usize,
    payload: &Value,
    mut msg_part_indices: Vec<usize>,
    sink: &mut DecoderSink,
) -> Result<()> {
    let done_phase = payload
        .pointer("/item/phase")
        .and_then(Value::as_str)
        .map(str::to_string);
    let done_id = payload
        .pointer("/item/id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let entry = dec.message_meta.entry(output_index).or_insert((None, None));
    if let Some(p) = done_phase {
        entry.0 = Some(p);
    }
    if let Some(id) = done_id {
        entry.1 = Some(id);
    }
    let (final_phase, final_id) = entry.clone();

    if msg_part_indices.is_empty() {
        if let Some(parts) = payload.pointer("/item/content").and_then(Value::as_array) {
            for (ci, part) in parts.iter().enumerate() {
                let coords = PartCoords {
                    output_index,
                    content_index: ci,
                    content_index_omitted: false,
                };
                match part.get("type").and_then(Value::as_str) {
                    Some("output_text") => {
                        if let Some(t) = part
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            let idx = push_message_text_delta(dec, coords, false, false, t, sink)?;
                            msg_part_indices.push(idx);
                        }
                    }
                    Some("refusal") => {
                        if let Some(r) = part
                            .get("refusal")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            let idx = push_message_text_delta(dec, coords, true, false, r, sink)?;
                            msg_part_indices.push(idx);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for idx in msg_part_indices {
        if let Some(ContentBlock::Text { phase, item_id, .. }) = dec.message.content.get_mut(idx) {
            if let Some(p) = &final_phase {
                *phase = Some(p.clone());
            }
            if let Some(id) = &final_id {
                *item_id = Some(id.clone());
            }
        }
        dec.close_slot(idx, sink);
    }
    Ok(())
}

fn finalize_non_message_output_item_done(
    dec: &mut OpenAiResponsesDecoder,
    output_index: usize,
    explicit_item_type: Option<&str>,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    if !dec.output_slots.contains_key(&output_index) {
        if let Some(item) = payload.get("item") {
            match explicit_item_type {
                Some("reasoning") => {
                    let item_id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    dec.ensure_thinking_slot(output_index, item_id, false, sink)?;
                }
                Some("function_call") => {
                    let _ = open_function_call_slot(
                        dec,
                        item,
                        output_index,
                        output_index,
                        false,
                        false,
                        sink,
                    )?;
                }
                _ => {}
            }
        }
    }
    let Some(&idx) = dec.output_slots.get(&output_index) else {
        return Ok(());
    };
    if let Some(item) = payload.get("item") {
        if let Some(ContentBlock::Thinking {
            thinking,
            signature,
            item_id,
            is_summary,
        }) = dec.message.content.get_mut(idx)
        {
            if let Some(enc) = item
                .get("encrypted_content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                *signature = Some(enc.to_string());
            }
            if let Some(id) = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                *item_id = Some(id.to_string());
            }
            if thinking.is_empty() {
                let mut fallback_text = String::new();
                let mut fallback_is_summary = false;
                for (field, field_is_summary) in [("content", false), ("summary", true)] {
                    if let Some(parts) = item.get(field).and_then(Value::as_array) {
                        for part in parts {
                            if let Some(t) = part
                                .get("text")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                            {
                                if !fallback_text.is_empty() {
                                    fallback_text.push_str("\n\n");
                                }
                                fallback_text.push_str(t);
                            }
                        }
                        if !fallback_text.is_empty() {
                            fallback_is_summary = field_is_summary;
                            break;
                        }
                    }
                }
                if !fallback_text.is_empty() {
                    *is_summary = fallback_is_summary;
                    thinking.push_str(&fallback_text);
                    if !dec.started_slots.get(&idx).copied().unwrap_or(false) {
                        dec.started_slots.insert(idx, true);
                        sink.push(AssistantMessageEvent::ThinkingStart { content_index: idx });
                    }
                    sink.push(AssistantMessageEvent::ThinkingDelta {
                        content_index: idx,
                        delta: fallback_text,
                    });
                }
            }
        } else if let Some(ContentBlock::ToolCall { raw_arguments, .. }) =
            dec.message.content.get_mut(idx)
        {
            if raw_arguments.is_empty() {
                if let Some(args) = item
                    .get("arguments")
                    .and_then(Value::as_str)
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
        payload.pointer("/item/status").and_then(Value::as_str) == Some("incomplete");
    if item_incomplete && mark_tool_call_truncated(&mut dec.message.content, idx) {
        dec.incomplete_tool_slots.insert(idx);
        return Ok(());
    }
    dec.close_slot(idx, sink);
    Ok(())
}

fn handle_output_item_done(
    dec: &mut OpenAiResponsesDecoder,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    let explicit_item_type = payload.pointer("/item/type").and_then(Value::as_str);
    let output_index = payload
        .get("output_index")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or_else(|| match explicit_item_type {
            Some("function_call") => dec.resolve_omitted_tool_output_index(),
            Some("reasoning") => dec.resolve_omitted_reasoning_output_index(),
            None if dec
                .last_omitted_tool_output_index
                .and_then(|oi| dec.output_slots.get(&oi).copied())
                .is_some_and(|idx| !dec.is_slot_closed(idx)) =>
            {
                dec.resolve_omitted_tool_output_index()
            }
            None if dec
                .active_reasoning_output_index
                .and_then(|oi| dec.output_slots.get(&oi).copied())
                .is_some_and(|idx| !dec.is_slot_closed(idx)) =>
            {
                dec.resolve_omitted_reasoning_output_index()
            }
            _ => 0,
        });
    let msg_part_indices: Vec<usize> = dec
        .message_content_slots
        .range((output_index, 0)..=(output_index, usize::MAX))
        .map(|(_, &idx)| idx)
        .collect();
    let is_message_item = match explicit_item_type {
        Some("message") => true,
        Some(_) => false,
        None => {
            let has_open_output_slot = dec
                .output_slots
                .get(&output_index)
                .is_some_and(|&idx| !dec.is_slot_closed(idx));
            let has_open_msg_part = msg_part_indices.iter().any(|&idx| !dec.is_slot_closed(idx));
            if has_open_output_slot && !has_open_msg_part {
                false
            } else {
                !msg_part_indices.is_empty() || dec.message_meta.contains_key(&output_index)
            }
        }
    };
    if is_message_item {
        finalize_message_output_item_done(dec, output_index, payload, msg_part_indices, sink)
    } else {
        finalize_non_message_output_item_done(dec, output_index, explicit_item_type, payload, sink)
    }
}

fn handle_terminal_response_event(
    dec: &mut OpenAiResponsesDecoder,
    event_type: &str,
    payload: &Value,
    sink: &mut DecoderSink,
) -> Result<()> {
    match event_type {
        "response.completed" | "response.incomplete" => {
            dec.saw_terminal = true;
            let is_incomplete = event_type == "response.incomplete"
                || payload.pointer("/response/status").and_then(Value::as_str)
                    == Some("incomplete");
            if is_incomplete {
                dec.response_incomplete = true;
            }
            let indices: Vec<usize> = (0..dec.message.content.len()).collect();
            for idx in indices {
                if dec.incomplete_tool_slots.contains(&idx) {
                    continue;
                }
                if is_incomplete
                    && !dec.closed_slots.get(&idx).copied().unwrap_or(false)
                    && mark_tool_call_truncated(&mut dec.message.content, idx)
                {
                    dec.incomplete_tool_slots.insert(idx);
                    continue;
                }
                dec.close_slot(idx, sink);
            }
            if let Some(resp) = payload.get("response") {
                dec.apply_usage(resp);
            }
            let has_tool_call = dec.message.content.iter().any(|b| {
                matches!(
                    b,
                    ContentBlock::ToolCall {
                        incomplete: false,
                        ..
                    }
                )
            });
            if dec.message.stop_reason != StopReason::Refusal {
                dec.message.stop_reason = if is_incomplete {
                    match payload
                        .pointer("/response/incomplete_details/reason")
                        .and_then(Value::as_str)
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
            Ok(())
        }
        "response.cancelled" => {
            if let Some(resp) = payload.get("response") {
                dec.apply_usage(resp);
            }
            Err(ProviderError::cancelled(
                "OpenAI Responses stream cancelled by upstream",
            ))
        }
        "response.failed" | "error" => {
            if let Some(resp) = payload.get("response") {
                dec.apply_usage(resp);
            }
            let err_obj = payload
                .pointer("/response/error")
                .filter(|v| !v.is_null())
                .or_else(|| payload.get("error").filter(|v| !v.is_null()))
                .unwrap_or(payload);
            Err(ProviderError::from_sse_error_object(
                err_obj,
                "OpenAI Responses stream failed",
            ))
        }
        _ => Ok(()),
    }
}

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
            .and_then(Value::as_str)
            .or(event.event.as_deref())
            .unwrap_or("");

        match event_type {
            "response.created" => {
                if let Some(id) = payload.pointer("/response/id").and_then(Value::as_str) {
                    self.message.response_id = Some(id.to_string());
                }
                Ok(())
            }
            "response.output_item.added" => handle_output_item_added(self, &payload, sink),
            "response.content_part.added" => handle_content_part_added(self, &payload, sink),
            "response.content_part.done" => handle_content_part_done(self, &payload, sink),
            "response.output_text.delta"
            | "response.output_text.done"
            | "response.refusal.delta"
            | "response.refusal.done" => {
                handle_text_or_refusal_event(self, event_type, &payload, sink)
            }
            "response.reasoning_summary_text.delta"
            | "response.reasoning_text.delta"
            | "response.reasoning_summary_text.done"
            | "response.reasoning_text.done" => {
                handle_reasoning_text_event(self, event_type, &payload, sink)
            }
            "response.function_call_arguments.delta" => {
                handle_function_call_args_event(self, false, &payload, sink);
                Ok(())
            }
            "response.function_call_arguments.done" => {
                handle_function_call_args_event(self, true, &payload, sink);
                Ok(())
            }
            "response.output_item.done" => handle_output_item_done(self, &payload, sink),
            "response.completed"
            | "response.incomplete"
            | "response.cancelled"
            | "response.failed"
            | "error" => handle_terminal_response_event(self, event_type, &payload, sink),
            _ => Ok(()),
        }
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
        crate::adapters::common::message_content_bytes(&self.message).saturating_add(meta_bytes)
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
