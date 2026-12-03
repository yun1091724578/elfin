use crate::adapters::{
    build_request_headers, join_url_path, resolve_tool_choice, ApiAdapter, AuthHeaderScheme,
    BuiltRequest, DecoderSink, SseDecoder,
};
use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::partial_json::{maybe_parse_partial_json, parse_final_tool_args};
use crate::secret::SecretString;
use crate::sse::SseEvent;
use crate::transform::{canonicalize_json, transform_messages};
use crate::types::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, Context, Message, Model,
    StopReason, StreamOptions, ToolChoice, UserContent,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Adapter for OpenAI Responses API (`POST /responses`).
///
/// Defaults to stateless full-context replay (`store: false` + `include: ["reasoning.encrypted_content"]`)
/// while preserving opaque `encrypted_content` and `item_id` for lossless multi-turn reasoning.
#[derive(Debug, Default, Clone)]
pub struct OpenAiResponsesAdapter;

impl ApiAdapter for OpenAiResponsesAdapter {
    fn api(&self) -> Api {
        Api::OpenAiResponses
    }

    fn build_request(
        &self,
        model: &Model,
        context: &Context,
        options: &StreamOptions,
        api_key: Option<&SecretString>,
    ) -> Result<BuiltRequest> {
        let compat = model.compat.clone().unwrap_or_default();
        let url = join_url_path(&model.base_url, "responses", &["/responses"]);
        let headers =
            build_request_headers(AuthHeaderScheme::Bearer, &[], model, options, api_key)?;

        let transformed = transform_messages(&context.messages, model);
        let mut input_items: Vec<Value> = Vec::new();

        for msg in &transformed {
            match msg {
                Message::User { content, .. } => {
                    let parts: Vec<Value> = content
                        .iter()
                        .map(|c| match c {
                            UserContent::Text { text } => {
                                json!({ "type": "input_text", "text": text })
                            }
                            UserContent::Image(img) => {
                                let url = if img.is_url {
                                    img.data.clone()
                                } else {
                                    format!("data:{};base64,{}", img.mime_type, img.data)
                                };
                                json!({ "type": "input_image", "image_url": url })
                            }
                        })
                        .collect();
                    input_items.push(json!({
                        "type": "message",
                        "role": "user",
                        "content": parts,
                    }));
                }
                Message::Assistant(asst) => {
                    for block in &asst.content {
                        match block {
                            ContentBlock::Thinking {
                                thinking,
                                signature,
                                item_id,
                            } => {
                                // In stateless mode (`store: false`), OpenAI Responses requires
                                // non-empty `encrypted_content` to replay a reasoning item; sending
                                // an item with `id`/summary but no ciphertext triggers `item not found`.
                                let Some(enc) = signature.as_deref().filter(|s| !s.is_empty())
                                else {
                                    continue;
                                };
                                let mut r_obj = Map::new();
                                r_obj.insert(
                                    "type".to_string(),
                                    Value::String("reasoning".to_string()),
                                );
                                if let Some(id) = item_id.as_deref().filter(|s| !s.is_empty()) {
                                    r_obj.insert("id".to_string(), Value::String(id.to_string()));
                                }
                                let summary = if thinking.is_empty() {
                                    Vec::new()
                                } else {
                                    vec![json!({ "type": "summary_text", "text": thinking })]
                                };
                                r_obj.insert("summary".to_string(), Value::Array(summary));
                                r_obj.insert(
                                    "encrypted_content".to_string(),
                                    Value::String(enc.to_string()),
                                );
                                input_items.push(Value::Object(r_obj));
                            }
                            ContentBlock::RedactedThinking { .. } => {}
                            ContentBlock::Text {
                                text,
                                phase,
                                item_id,
                                is_refusal,
                            } => {
                                if !text.is_empty() {
                                    // Preserve exact output item boundaries, original `id`, and per-part
                                    // `output_text` vs `refusal` content types:
                                    // - Consecutive Text blocks sharing the same `Some(item_id)` (and
                                    //   matching `phase`) are reassembled into a single ResponseOutputMessage
                                    //   item's `content` array in original part order.
                                    // - Refusal blocks always encode `{ "type": "refusal", "refusal": text }`.
                                    // - Without `item_id` (plain/cross-provider history): EasyInputMessage shape.
                                    let part_json = if *is_refusal {
                                        json!({
                                            "type": "refusal",
                                            "refusal": text
                                        })
                                    } else {
                                        json!({
                                            "type": "output_text",
                                            "text": text,
                                            "annotations": []
                                        })
                                    };

                                    let clean_item_id =
                                        item_id.as_deref().filter(|s| !s.is_empty());
                                    let mut merged_into_prev = false;
                                    if let Some(id) = clean_item_id {
                                        if let Some(Value::Object(prev)) = input_items.last_mut() {
                                            let same_msg = prev.get("type").and_then(Value::as_str)
                                                == Some("message")
                                                && prev.get("role").and_then(Value::as_str)
                                                    == Some("assistant")
                                                && prev.get("id").and_then(Value::as_str)
                                                    == Some(id)
                                                && prev.get("phase").and_then(Value::as_str)
                                                    == phase.as_deref();
                                            if same_msg {
                                                if let Some(Value::Array(arr)) =
                                                    prev.get_mut("content")
                                                {
                                                    arr.push(part_json.clone());
                                                    merged_into_prev = true;
                                                }
                                            }
                                        }
                                    }

                                    if !merged_into_prev {
                                        let mut msg_obj = Map::new();
                                        msg_obj.insert(
                                            "type".to_string(),
                                            Value::String("message".to_string()),
                                        );
                                        msg_obj.insert(
                                            "role".to_string(),
                                            Value::String("assistant".to_string()),
                                        );
                                        if let Some(p) = phase {
                                            msg_obj.insert(
                                                "phase".to_string(),
                                                Value::String(p.clone()),
                                            );
                                        }
                                        if let Some(id) = clean_item_id {
                                            msg_obj.insert(
                                                "id".to_string(),
                                                Value::String(id.to_string()),
                                            );
                                            msg_obj.insert(
                                                "status".to_string(),
                                                Value::String("completed".to_string()),
                                            );
                                            msg_obj.insert(
                                                "content".to_string(),
                                                Value::Array(vec![part_json]),
                                            );
                                        } else if *is_refusal {
                                            msg_obj.insert(
                                                "content".to_string(),
                                                Value::Array(vec![part_json]),
                                            );
                                        } else {
                                            msg_obj.insert(
                                                "content".to_string(),
                                                Value::String(text.clone()),
                                            );
                                        }
                                        input_items.push(Value::Object(msg_obj));
                                    }
                                }
                            }
                            ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                                raw_arguments,
                                parse_error,
                                incomplete,
                            } => {
                                if *incomplete {
                                    continue;
                                }
                                let args_str = if parse_error.is_none() && !raw_arguments.is_empty()
                                {
                                    raw_arguments.clone()
                                } else if arguments.is_object() {
                                    serde_json::to_string(&canonicalize_json(arguments))
                                        .unwrap_or_else(|_| "{}".to_string())
                                } else {
                                    "{}".to_string()
                                };
                                input_items.push(json!({
                                    "type": "function_call",
                                    "call_id": id,
                                    "name": name,
                                    "arguments": args_str,
                                }));
                            }
                        }
                    }
                }
                Message::ToolResult(tr) => {
                    let has_image = tr
                        .content
                        .iter()
                        .any(|c| matches!(c, UserContent::Image(_)));
                    let output_val = if has_image {
                        let items: Vec<Value> = tr
                            .content
                            .iter()
                            .map(|c| match c {
                                UserContent::Text { text } => {
                                    json!({ "type": "input_text", "text": text })
                                }
                                UserContent::Image(img) => {
                                    let url = if img.is_url {
                                        img.data.clone()
                                    } else {
                                        format!("data:{};base64,{}", img.mime_type, img.data)
                                    };
                                    json!({ "type": "input_image", "image_url": url })
                                }
                            })
                            .collect();
                        Value::Array(items)
                    } else {
                        let output_text = tr
                            .content
                            .iter()
                            .filter_map(|c| match c {
                                UserContent::Text { text } => Some(text.as_str()),
                                _ => None,
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        Value::String(output_text)
                    };
                    input_items.push(json!({
                        "type": "function_call_output",
                        "call_id": tr.tool_call_id,
                        "output": output_val,
                    }));
                }
            }
        }

        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(model.id.clone()));
        body.insert("input".to_string(), Value::Array(input_items));
        body.insert("stream".to_string(), Value::Bool(true));
        if compat.supports_store {
            body.insert("store".to_string(), Value::Bool(false));
        }

        if let Some(sys) = &context.system_prompt {
            if !sys.is_empty() {
                body.insert("instructions".to_string(), Value::String(sys.clone()));
            }
        }
        let reasoning_active = model.reasoning || options.reasoning_effort.is_some();
        if let Some(temp) = options.temperature {
            // OpenAI reasoning models reject explicit `temperature` parameter.
            if !reasoning_active {
                body.insert("temperature".to_string(), json!(temp));
            }
        }
        if let Some(max_tokens) = options.max_tokens {
            body.insert("max_output_tokens".to_string(), json!(max_tokens));
        }

        if reasoning_active {
            let mut reasoning = Map::new();
            if compat.supports_reasoning_effort {
                if let Some(effort) = options.reasoning_effort {
                    reasoning.insert(
                        "effort".to_string(),
                        Value::String(effort.as_openai_str().to_string()),
                    );
                }
            }
            reasoning.insert("summary".to_string(), Value::String("auto".to_string()));
            body.insert("reasoning".to_string(), Value::Object(reasoning));
            body.insert(
                "include".to_string(),
                json!(["reasoning.encrypted_content"]),
            );
        }

        if !context.tools.is_empty() {
            let tools: Vec<Value> = context
                .tools
                .iter()
                .map(|t| {
                    let mut obj = Map::new();
                    obj.insert("type".to_string(), Value::String("function".to_string()));
                    obj.insert("name".to_string(), Value::String(t.name.clone()));
                    obj.insert(
                        "description".to_string(),
                        Value::String(t.description.clone()),
                    );
                    obj.insert("parameters".to_string(), canonicalize_json(&t.parameters));
                    if compat.supports_strict_tools {
                        if let Some(strict) = t.strict {
                            obj.insert("strict".to_string(), Value::Bool(strict));
                        }
                    }
                    Value::Object(obj)
                })
                .collect();
            body.insert("tools".to_string(), Value::Array(tools));
        }

        if let Some(choice) = resolve_tool_choice(&context.tools, context.tool_choice.as_ref())? {
            let val = match choice {
                ToolChoice::Auto => Value::String("auto".to_string()),
                ToolChoice::None => Value::String("none".to_string()),
                ToolChoice::Required => Value::String("required".to_string()),
                ToolChoice::Tool { name } => json!({
                    "type": "function",
                    "name": name,
                }),
            };
            body.insert("tool_choice".to_string(), val);
        }

        Ok(BuiltRequest {
            url,
            headers,
            payload: Value::Object(body),
        })
    }

    fn new_decoder(&self, model: &Model) -> Box<dyn SseDecoder> {
        Box::new(OpenAiResponsesDecoder::new(model))
    }
}

struct OpenAiResponsesDecoder {
    model: Model,
    message: AssistantMessage,
    /// Maps non-message Responses `output_index` (`reasoning`, `function_call`) -> `message.content` index.
    output_slots: BTreeMap<usize, usize>,
    /// Per-message output item metadata (`output_index` -> `(phase, item_id)`).
    message_meta: BTreeMap<usize, (Option<String>, Option<String>)>,
    /// Maps message `(output_index, content_index)` -> `message.content` index so multiple
    /// parts (`output_text`, `refusal`) inside one output item never overwrite each other.
    message_content_slots: BTreeMap<(usize, usize), usize>,
    /// Tracks split fallback slots when a compatible endpoint omits `content_index` and collides
    /// on `(output_index, content_index)` with a different part kind (`output_text` vs `refusal`),
    /// ensuring consecutive deltas of the split kind append into the same slot.
    split_content_slots: BTreeMap<(usize, usize, bool), usize>,
    /// Track which content indices have emitted their `*Start` event.
    started_slots: BTreeMap<usize, bool>,
    /// Track which content indices have emitted their `*End` event.
    closed_slots: BTreeMap<usize, bool>,
    /// Tool-call content indices explicitly marked `status: "incomplete"` on `output_item.done`.
    /// Must never be closed or emit `ToolCallEnd` on a subsequent `response.completed` or EOF.
    incomplete_tool_slots: std::collections::BTreeSet<usize>,
    reasoning_summary_indices: BTreeMap<usize, usize>,
    last_omitted_tool_output_index: Option<usize>,
    saw_terminal: bool,
    response_incomplete: bool,
}

impl OpenAiResponsesDecoder {
    fn new(model: &Model) -> Self {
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
            reasoning_summary_indices: BTreeMap::new(),
            last_omitted_tool_output_index: None,
            saw_terminal: false,
            response_incomplete: false,
        }
    }

    fn check_block_capacity(&self, sink: &DecoderSink) -> Result<()> {
        if self.message.content.len() >= sink.max_content_blocks() {
            return Err(ProviderError::new(
                ProviderErrorKind::Protocol,
                format!(
                    "stream content blocks exceeded maximum allowed limit of {}",
                    sink.max_content_blocks()
                ),
            ));
        }
        Ok(())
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

    fn allocate_omitted_output_index(&self) -> usize {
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

    fn resolve_omitted_tool_output_index(&self) -> usize {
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
            .unwrap_or(0)
    }

    fn is_slot_closed(&self, content_idx: usize) -> bool {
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

    fn close_open_fallback_slots_for_new_part(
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

    #[allow(clippy::too_many_arguments)]
    fn ensure_message_part_slot(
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
                    self.check_block_capacity(sink)?;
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
            self.check_block_capacity(sink)?;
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

    fn ensure_thinking_slot(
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
            self.check_block_capacity(sink)?;
            let idx = self.message.content.len();
            self.message.content.push(ContentBlock::Thinking {
                thinking: String::new(),
                signature: None,
                item_id,
            });
            self.output_slots.insert(output_index, idx);
            idx
        };
        if emit_start
            && !self.is_slot_closed(idx)
            && !self.started_slots.get(&idx).copied().unwrap_or(false)
        {
            self.started_slots.insert(idx, true);
            sink.push(AssistantMessageEvent::ThinkingStart { content_index: idx });
        }
        Ok(Some(idx))
    }

    fn close_slot(&mut self, content_idx: usize, sink: &mut DecoderSink) {
        if self.is_slot_closed(content_idx) {
            return;
        }
        self.closed_slots.insert(content_idx, true);
        // Once a fallback split slot is closed, evict it so any subsequent independent part
        // (e.g. a second refusal on an omitted-`content_index` stream) allocates a fresh slot
        // instead of emitting `TextDelta` after `TextEnd`.
        self.split_content_slots
            .retain(|_, idx| *idx != content_idx);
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

    fn apply_usage(&mut self, resp: &Value) {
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
                        self.check_block_capacity(sink)?;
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
                                    self.check_block_capacity(sink)?;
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
                        if item_incomplete {
                            if let Some(ContentBlock::ToolCall {
                                arguments,
                                parse_error,
                                incomplete,
                                ..
                            }) = self.message.content.get_mut(idx)
                            {
                                *arguments = Value::Null;
                                *incomplete = true;
                                if parse_error.is_none() {
                                    *parse_error = Some(
                                        "tool call incomplete (response truncated)".to_string(),
                                    );
                                }
                                self.incomplete_tool_slots.insert(idx);
                                return Ok(());
                            }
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
                    if is_incomplete && !self.closed_slots.get(&idx).copied().unwrap_or(false) {
                        if let Some(ContentBlock::ToolCall {
                            arguments,
                            parse_error,
                            incomplete,
                            ..
                        }) = self.message.content.get_mut(idx)
                        {
                            *arguments = Value::Null;
                            *incomplete = true;
                            if parse_error.is_none() {
                                *parse_error =
                                    Some("tool call incomplete (response truncated)".to_string());
                            }
                            self.incomplete_tool_slots.insert(idx);
                            continue;
                        }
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
