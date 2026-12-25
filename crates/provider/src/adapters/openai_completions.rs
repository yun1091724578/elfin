use crate::adapters::common::{
    build_request_headers, clean_cache_key, is_header_value_safe, is_reserved_transport_header,
    join_url_path, resolve_tool_choice, ApiAdapter, AuthHeaderScheme, BuiltRequest, DecoderSink,
    SseDecoder,
};
use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::partial_json::{maybe_parse_partial_json, parse_final_tool_args};
use crate::secret::SecretString;
use crate::sse::SseEvent;
use crate::transform::{canonicalize_json, to_canonical_json_string, transform_messages};
use crate::types::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, Context, MaxTokensField, Message,
    Model, OpenAiCompat, StopReason, StreamOptions, ToolChoice, UserContent,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Adapter for OpenAI Chat Completions (`POST /chat/completions`) and OpenAI-compatible
/// third-party endpoints (DeepSeek, OpenRouter, vLLM, Ollama, relays, etc.).
#[derive(Debug, Default, Clone)]
pub struct OpenAiCompletionsAdapter;

fn is_safe_session_header_name(name: &str) -> bool {
    !name.is_empty()
        && !is_reserved_transport_header(name)
        && reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
}

impl ApiAdapter for OpenAiCompletionsAdapter {
    fn api(&self) -> Api {
        Api::OpenAiCompletions
    }

    fn build_request(
        &self,
        model: &Model,
        context: &Context,
        options: &StreamOptions,
        api_key: Option<&SecretString>,
    ) -> Result<BuiltRequest> {
        let compat = model.compat.clone().unwrap_or_default();
        let url = join_url_path(&model.base_url, "chat/completions", &["/chat/completions"]);
        let mut extra_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(hdr_name) = compat
            .session_id_header
            .as_deref()
            .map(str::trim)
            .filter(|h| is_safe_session_header_name(h))
        {
            if let Some(key) = clean_cache_key(options).filter(|k| is_header_value_safe(k)) {
                extra_headers.push((hdr_name, key));
            }
        }
        let headers = build_request_headers(
            AuthHeaderScheme::Bearer,
            &extra_headers,
            model,
            options,
            api_key,
        )?;

        let transformed = transform_messages(&context.messages, model);

        enum PendingWireItem<'a> {
            Wire { value: Value, is_user: bool },
            Assistant(&'a AssistantMessage),
        }

        let mut pending_items: Vec<PendingWireItem<'_>> = Vec::new();

        if let Some(sys) = &context.system_prompt {
            if !sys.is_empty() {
                let role = if model.reasoning && compat.supports_developer_role {
                    "developer"
                } else {
                    "system"
                };
                pending_items.push(PendingWireItem::Wire {
                    value: json!({ "role": role, "content": sys }),
                    is_user: false,
                });
            }
        }

        // Emit all wire messages first so DeepSeek-style `reasoning_content` replay is
        // synchronized 100% against the actual emitted wire `role: "user"` boundaries
        // (including `flush_pending_tool_images` synthetic user messages and all wire user turns).
        let mut pending_tool_images: Vec<(&str, &elfin_ir::ImageContent)> = Vec::new();
        for msg in &transformed {
            match msg {
                Message::User { content, .. } => {
                    if let Some(img_msg) = flush_pending_tool_images(&mut pending_tool_images) {
                        pending_items.push(PendingWireItem::Wire {
                            value: img_msg,
                            is_user: true,
                        });
                    }
                    pending_items.push(PendingWireItem::Wire {
                        value: encode_user_message(content, compat.supports_image_input),
                        is_user: true,
                    });
                }
                Message::Assistant(asst) => {
                    if let Some(img_msg) = flush_pending_tool_images(&mut pending_tool_images) {
                        pending_items.push(PendingWireItem::Wire {
                            value: img_msg,
                            is_user: true,
                        });
                    }
                    pending_items.push(PendingWireItem::Assistant(asst));
                }
                Message::ToolResult(tr) => {
                    let mut text =
                        flatten_user_content_text(&tr.content, compat.supports_image_input);
                    for ctx_block in &tr.context_blocks {
                        if !ctx_block.trim().is_empty() {
                            if !text.is_empty() {
                                text.push('\n');
                            }
                            text.push_str(ctx_block);
                        }
                    }
                    if compat.supports_image_input {
                        for item in &tr.content {
                            if let UserContent::Image(img) = item {
                                pending_tool_images.push((tr.tool_call_id.as_str(), img));
                            }
                        }
                    }
                    pending_items.push(PendingWireItem::Wire {
                        value: json!({
                            "role": "tool",
                            "tool_call_id": tr.tool_call_id,
                            "content": text,
                        }),
                        is_user: false,
                    });
                }
            }
        }
        if let Some(img_msg) = flush_pending_tool_images(&mut pending_tool_images) {
            pending_items.push(PendingWireItem::Wire {
                value: img_msg,
                is_user: true,
            });
        }

        let last_wire_user_pos = pending_items
            .iter()
            .rposition(|item| matches!(item, PendingWireItem::Wire { is_user: true, .. }));

        let mut wire_messages: Vec<Value> = Vec::with_capacity(pending_items.len());
        for (pos, item) in pending_items.into_iter().enumerate() {
            match item {
                PendingWireItem::Wire { value, .. } => wire_messages.push(value),
                PendingWireItem::Assistant(asst) => {
                    let include_reasoning =
                        !options.disable_reasoning && last_wire_user_pos.is_none_or(|u| pos > u);
                    let same_chat_model = asst.api == Api::OpenAiCompletions
                        && asst.provider == model.provider
                        && asst.model == model.id;
                    if let Some(v) = encode_assistant_message(
                        asst,
                        &compat,
                        include_reasoning,
                        model.reasoning && !options.disable_reasoning,
                        same_chat_model,
                    ) {
                        push_or_merge_openai_assistant(&mut wire_messages, v);
                    }
                }
            }
        }

        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(model.id.clone()));
        body.insert("messages".to_string(), Value::Array(wire_messages));
        body.insert("stream".to_string(), Value::Bool(true));

        if compat.supports_usage_in_streaming {
            body.insert(
                "stream_options".to_string(),
                json!({ "include_usage": true }),
            );
        }
        if compat.supports_store {
            body.insert("store".to_string(), Value::Bool(false));
        }

        let reasoning_active = !options.disable_reasoning
            && (model.reasoning
                || (options.reasoning_effort.is_some() && compat.supports_reasoning_effort));
        let catalog_supports_temperature = elfin_ir::catalog::lookup_known_model(&model.id)
            .is_none_or(|spec| spec.supports_temperature);
        let effective_supports_temperature =
            compat.supports_temperature && catalog_supports_temperature;
        if let Some(temp) = options.temperature {
            // Fixed-temperature endpoints (`supports_temperature == false`) and active reasoning
            // models (e.g. OpenAI o1/o3/gpt-5, Moonshot kimi-k2.5/k3) reject explicit `temperature`.
            if effective_supports_temperature && !reasoning_active {
                body.insert("temperature".to_string(), json!(temp));
            }
        }
        if let Some(max_tokens) = options.max_tokens {
            let field = match compat.max_tokens_field {
                MaxTokensField::MaxCompletionTokens => "max_completion_tokens",
                MaxTokensField::MaxTokens => "max_tokens",
            };
            body.insert(field.to_string(), json!(max_tokens));
        }
        if !options.disable_reasoning {
            if let Some(effort) = options.reasoning_effort {
                if compat.supports_reasoning_effort {
                    body.insert(
                        "reasoning_effort".to_string(),
                        Value::String(effort.as_openai_str().to_string()),
                    );
                }
            }
        }
        let thinking_enable_param = options
            .thinking_enable_param
            .as_deref()
            .or(compat.thinking_enable_param.as_deref())
            .map(str::trim)
            .filter(|p| !p.is_empty());
        if let Some(param) = thinking_enable_param {
            if param == "thinking" {
                if model.reasoning
                    || reasoning_active
                    || options.disable_reasoning
                    || options.thinking_enable_param.is_some()
                {
                    let mode = if reasoning_active {
                        "enabled"
                    } else {
                        "disabled"
                    };
                    body.insert(param.to_string(), json!({ "type": mode }));
                }
            } else {
                body.insert(param.to_string(), Value::Bool(reasoning_active));
            }
        }

        if !context.tools.is_empty() {
            let tools: Vec<Value> = context
                .tools
                .iter()
                .map(|t| {
                    let mut func = Map::new();
                    func.insert("name".to_string(), Value::String(t.name.clone()));
                    func.insert(
                        "description".to_string(),
                        Value::String(t.description.clone()),
                    );
                    func.insert("parameters".to_string(), canonicalize_json(&t.parameters));
                    if compat.supports_strict_tools {
                        if let Some(strict) = t.strict {
                            func.insert("strict".to_string(), Value::Bool(strict));
                        }
                    }
                    json!({ "type": "function", "function": Value::Object(func) })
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
                    "function": { "name": name }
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
        Box::new(OpenAiCompletionsDecoder::new(model))
    }
}

fn encode_user_message(content: &[UserContent], supports_image_input: bool) -> Value {
    if content.len() == 1 {
        if let UserContent::Text { text } = &content[0] {
            return json!({ "role": "user", "content": text });
        }
    }
    if !supports_image_input {
        return json!({
            "role": "user",
            "content": flatten_user_content_text(content, false),
        });
    }
    let parts: Vec<Value> = content
        .iter()
        .map(|part| match part {
            UserContent::Text { text } => json!({ "type": "text", "text": text }),
            UserContent::Image(img) => {
                let url = if img.is_url {
                    img.data.clone()
                } else {
                    format!("data:{};base64,{}", img.mime_type, img.data)
                };
                json!({
                    "type": "image_url",
                    "image_url": { "url": url }
                })
            }
        })
        .collect();
    json!({ "role": "user", "content": parts })
}

fn encode_assistant_message(
    asst: &AssistantMessage,
    compat: &OpenAiCompat,
    include_reasoning: bool,
    model_reasoning: bool,
    same_chat_model: bool,
) -> Option<Value> {
    let mut text_buf = String::new();
    let mut refusal_buf = String::new();
    let mut thinking_buf = String::new();
    let mut tool_calls = Vec::new();

    for block in &asst.content {
        match block {
            ContentBlock::Text {
                text, is_refusal, ..
            } => {
                if *is_refusal {
                    refusal_buf.push_str(text);
                } else {
                    text_buf.push_str(text);
                }
            }
            ContentBlock::Thinking { thinking, .. } => {
                if !thinking.is_empty() {
                    thinking_buf.push_str(thinking);
                }
            }
            ContentBlock::RedactedThinking { .. } => {}
            ContentBlock::ToolCall {
                id,
                name,
                arguments,
                raw_arguments,
                parse_error,
                ..
            } => {
                let args_str = if parse_error.is_none() && !raw_arguments.is_empty() {
                    raw_arguments.clone()
                } else if arguments.is_object() {
                    to_canonical_json_string(arguments).unwrap_or_else(|_| "{}".to_string())
                } else {
                    "{}".to_string()
                };
                tool_calls.push(json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": args_str,
                    }
                }));
            }
        }
    }

    let explicit_reasoning_content = matches!(
        compat.thinking_format,
        crate::types::ThinkingFormat::ReasoningContent
    );
    // Protocol-level self-consistency: if the exact same `/chat/completions` model just emitted
    // reasoning deltas during an in-flight tool-call chain in the current user turn, preserve
    // `reasoning_content` even for uncataloged OpenAI-compatible models (e.g. Qwen3/GLM/vLLM).
    // Official OpenAI `/chat/completions` never emits `delta.reasoning_content`, so `thinking_buf`
    // remains empty there.
    let same_model_interleaved_reasoning =
        same_chat_model && !thinking_buf.is_empty() && !tool_calls.is_empty();
    let emit_thinking = include_reasoning
        && ((explicit_reasoning_content
            && (!thinking_buf.is_empty() || (model_reasoning && !tool_calls.is_empty())))
            || same_model_interleaved_reasoning);

    if text_buf.is_empty() && refusal_buf.is_empty() && tool_calls.is_empty() && !emit_thinking {
        return None;
    }

    let mut obj = Map::new();
    obj.insert("role".to_string(), Value::String("assistant".to_string()));
    if !text_buf.is_empty() {
        obj.insert("content".to_string(), Value::String(text_buf));
    } else if !refusal_buf.is_empty() || !tool_calls.is_empty() {
        obj.insert("content".to_string(), Value::Null);
    } else {
        obj.insert("content".to_string(), Value::String(String::new()));
    }
    if !refusal_buf.is_empty() {
        obj.insert("refusal".to_string(), Value::String(refusal_buf));
    }
    if emit_thinking {
        obj.insert("reasoning_content".to_string(), Value::String(thinking_buf));
    }
    if !tool_calls.is_empty() {
        obj.insert("tool_calls".to_string(), Value::Array(tool_calls));
    }
    Some(Value::Object(obj))
}

/// Coalesce adjacent pure-text `role: "assistant"` wire messages (e.g., an `Interrupted` partial
/// answer followed by its bare-resume continuation) so strict role-alternating OpenAI-compatible
/// gateways never reject consecutive assistant messages with HTTP 400.
fn push_or_merge_openai_assistant(wire_messages: &mut Vec<Value>, next: Value) {
    if let (Some(Value::Object(prev_obj)), Value::Object(next_obj)) =
        (wire_messages.last_mut(), &next)
    {
        let both_pure_text_assistant = prev_obj.get("role").and_then(Value::as_str)
            == Some("assistant")
            && next_obj.get("role").and_then(Value::as_str) == Some("assistant")
            && !prev_obj.contains_key("tool_calls")
            && !next_obj.contains_key("tool_calls")
            && !prev_obj.contains_key("reasoning_content")
            && !next_obj.contains_key("reasoning_content")
            && prev_obj.get("content").and_then(Value::as_str).is_some()
            && next_obj.get("content").and_then(Value::as_str).is_some();
        if both_pure_text_assistant {
            if let (Some(Value::String(prev_text)), Some(next_text)) = (
                prev_obj.get_mut("content"),
                next_obj.get("content").and_then(Value::as_str),
            ) {
                if !prev_text.is_empty() && !next_text.is_empty() {
                    prev_text.push('\n');
                }
                prev_text.push_str(next_text);
                return;
            }
        }
    }
    wire_messages.push(next);
}

fn flush_pending_tool_images(pending: &mut Vec<(&str, &elfin_ir::ImageContent)>) -> Option<Value> {
    if pending.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(1 + pending.len());
    parts.push(json!({
        "type": "text",
        "text": "Attached image(s) from tool result(s):"
    }));
    for (_call_id, img) in pending.drain(..) {
        let url = if img.is_url {
            img.data.clone()
        } else {
            format!("data:{};base64,{}", img.mime_type, img.data)
        };
        parts.push(json!({
            "type": "image_url",
            "image_url": { "url": url }
        }));
    }
    Some(json!({ "role": "user", "content": parts }))
}

fn flatten_user_content_text(content: &[UserContent], supports_image_input: bool) -> String {
    let mut out = String::new();
    for item in content {
        match item {
            UserContent::Text { text } => {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(text);
            }
            UserContent::Image(img) => {
                if !out.is_empty() {
                    out.push('\n');
                }
                if supports_image_input {
                    out.push_str(&format!(
                        "[image: {} (attached in following user message)]",
                        img.mime_type
                    ));
                } else {
                    out.push_str(&format!(
                        "[image: {} (omitted: model/endpoint does not support image_url input)]",
                        img.mime_type
                    ));
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTextBlock {
    Text(usize),
    Refusal(usize),
    Thinking(usize),
}

struct OpenAiCompletionsDecoder {
    model: Model,
    message: AssistantMessage,
    active_text: Option<ActiveTextBlock>,
    tool_call_slots: BTreeMap<usize, usize>,
    tool_call_ids: std::collections::HashMap<String, usize>,
    /// Latest allocated wire slot for each explicit upstream `index`, so follow-up `id`-less deltas
    /// route to the newly collided tool call rather than corrupting slot 0.
    active_wire_by_explicit_index: BTreeMap<usize, usize>,
    /// Wire slots that already received an explicit upstream `id` (vs. synthetic placeholder `call_N`).
    explicit_id_slots: std::collections::HashSet<usize>,
    closed_tool_slots: BTreeMap<usize, bool>,
    // Cache details can precede the prompt count, so keep the raw observation.
    reported_cached: u64,
    saw_done: bool,
    saw_finish_reason: bool,
    /// Latches `true` whenever a truncating finish reason (`length` / `content_filter`) is seen so a
    /// subsequent benign `finish_reason: "stop"` / `"tool_calls"` chunk or `[DONE]` can never
    /// downgrade the stop reason or fabricate `ToolCallEnd`.
    saw_truncated_finish: bool,
}

impl OpenAiCompletionsDecoder {
    fn new(model: &Model) -> Self {
        Self {
            message: AssistantMessage::empty_for(model),
            model: model.clone(),
            active_text: None,
            tool_call_slots: BTreeMap::new(),
            tool_call_ids: std::collections::HashMap::new(),
            active_wire_by_explicit_index: BTreeMap::new(),
            explicit_id_slots: std::collections::HashSet::new(),
            closed_tool_slots: BTreeMap::new(),
            reported_cached: 0,
            saw_done: false,
            saw_finish_reason: false,
            saw_truncated_finish: false,
        }
    }

    fn close_text_active(&mut self, sink: &mut DecoderSink) {
        let Some(active) = self.active_text.take() else {
            return;
        };
        match active {
            ActiveTextBlock::Text(idx) | ActiveTextBlock::Refusal(idx) => {
                if let Some(ContentBlock::Text { text, .. }) = self.message.content.get(idx) {
                    sink.push(AssistantMessageEvent::TextEnd {
                        content_index: idx,
                        content: text.clone(),
                    });
                }
            }
            ActiveTextBlock::Thinking(idx) => {
                if let Some(ContentBlock::Thinking {
                    thinking,
                    signature,
                    ..
                }) = self.message.content.get(idx)
                {
                    sink.push(AssistantMessageEvent::ThinkingEnd {
                        content_index: idx,
                        content: thinking.clone(),
                        signature: signature.clone(),
                    });
                }
            }
        }
    }

    fn close_all_open(&mut self, sink: &mut DecoderSink) {
        self.close_text_active(sink);
        let truncated = self.saw_truncated_finish
            || matches!(
                self.message.stop_reason,
                StopReason::Length | StopReason::ContentFilter | StopReason::Refusal
            );
        let indices: Vec<usize> = self.tool_call_slots.values().copied().collect();
        for idx in indices {
            if truncated {
                // Output limit / content filter truncated the response: keep unclosed tool calls
                // incomplete (never emit `ToolCallEnd` or set `incomplete = false`) so callers and
                // history replay never treat truncated arguments as valid tool invocations.
                if !self.closed_tool_slots.get(&idx).copied().unwrap_or(false) {
                    crate::adapters::common::mark_tool_call_truncated(
                        &mut self.message.content,
                        idx,
                    );
                }
            } else {
                self.finalize_tool_call(idx, sink);
            }
        }
    }

    fn finalize_tool_call(&mut self, idx: usize, sink: &mut DecoderSink) {
        if self.closed_tool_slots.get(&idx).copied().unwrap_or(false) {
            return;
        }
        self.closed_tool_slots.insert(idx, true);
        if let Some(ContentBlock::ToolCall {
            id,
            name,
            arguments,
            raw_arguments,
            parse_error,
            incomplete,
        }) = self.message.content.get_mut(idx)
        {
            let (parsed, err) = parse_final_tool_args(raw_arguments);
            *arguments = parsed.clone();
            *parse_error = err.clone();
            *incomplete = false;
            sink.push(AssistantMessageEvent::ToolCallEnd {
                content_index: idx,
                id: id.clone(),
                name: name.clone(),
                arguments: parsed,
                raw_arguments: raw_arguments.clone(),
                parse_error: err,
            });
        }
    }
}

impl SseDecoder for OpenAiCompletionsDecoder {
    fn on_event(&mut self, event: &SseEvent, sink: &mut DecoderSink) -> Result<()> {
        let data = event.data.trim();
        if data.is_empty() {
            return Ok(());
        }
        if data == "[DONE]" {
            self.close_all_open(sink);
            self.saw_done = true;
            return Ok(());
        }

        let chunk: Value = serde_json::from_str(data).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                format!("invalid JSON in OpenAI Completions SSE chunk: {e}"),
            )
        })?;

        // Handle in-band error object returned inside HTTP 200 SSE stream.
        if let Some(err_obj) = chunk.get("error").filter(|v| !v.is_null()) {
            return Err(ProviderError::from_sse_error_object(
                err_obj,
                "upstream error in SSE stream",
            ));
        }

        if let Some(id) = chunk.get("id").and_then(|v| v.as_str()) {
            if self.message.response_id.is_none() {
                self.message.response_id = Some(id.to_string());
            }
        }

        // Usage chunk (often arrives on the final chunk with empty `choices`).
        // Saturating arithmetic prevents overflow panics on malformed/adversarial upstream counts.
        if let Some(usage) = chunk
            .get("usage")
            .and_then(|u| u.as_object())
            .filter(|m| !m.is_empty())
        {
            // Gateways may split a cumulative snapshot across multiple chunks.
            let previous = &self.message.usage;
            let count = |key: &str| usage.get(key).and_then(|v| v.as_u64());
            let prompt_tokens = count("prompt_tokens").unwrap_or_else(|| previous.prompt_tokens());
            let completion_tokens = count("completion_tokens").unwrap_or(previous.output);
            self.reported_cached = usage
                .get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(|v| v.as_u64())
                .or_else(|| count("prompt_cache_hit_tokens"))
                .unwrap_or(self.reported_cached);
            let cached = self.reported_cached.min(prompt_tokens);
            self.message.usage.input = prompt_tokens - cached;
            self.message.usage.cache_read = cached;
            self.message.usage.output = completion_tokens;
            self.message.usage.total_tokens = count("total_tokens")
                .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));
            self.message.usage.compute_cost(&self.model.cost);
        }

        let Some(choice) = chunk
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
        else {
            return Ok(());
        };

        if let Some(reason) = choice
            .get("finish_reason")
            .and_then(|r| r.as_str())
            .filter(|s| !s.is_empty())
        {
            if matches!(
                reason,
                "error" | "insufficient_system_resource" | "network_error"
            ) {
                if let Some(err_obj) = choice.get("error").filter(|v| v.is_object()) {
                    return Err(ProviderError::from_sse_error_object(
                        err_obj,
                        "upstream stream error",
                    ));
                }
                return Err(ProviderError::new(
                    ProviderErrorKind::Upstream { status: Some(503) },
                    format!("upstream stream interrupted with finish_reason `{reason}`"),
                ));
            }
            self.saw_finish_reason = true;
            if matches!(reason, "length" | "content_filter") {
                self.saw_truncated_finish = true;
            }
            // Preserve Refusal if delta.refusal was already observed; OpenAI sends
            // `finish_reason: "stop"` after refusal deltas. Also never downgrade a
            // previously observed truncating finish reason to `Stop`.
            if self.message.stop_reason != StopReason::Refusal {
                let mapped = match reason {
                    "stop" => StopReason::Stop,
                    "length" => StopReason::Length,
                    "tool_calls" | "function_call" => StopReason::ToolUse,
                    "content_filter" => StopReason::ContentFilter,
                    _ => StopReason::Stop,
                };
                if !(self.saw_truncated_finish
                    && matches!(mapped, StopReason::Stop | StopReason::ToolUse))
                {
                    self.message.stop_reason = mapped;
                }
            }
        }

        if let Some(delta) = choice.get("delta") {
            // 1. Reasoning / thinking delta (`reasoning_content` or `reasoning`).
            let reasoning_delta = delta
                .get("reasoning_content")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    delta
                        .get("reasoning")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                });

            if let Some(r_text) = reasoning_delta {
                let idx = match self.active_text {
                    Some(ActiveTextBlock::Thinking(i)) => i,
                    _ => {
                        self.close_text_active(sink);
                        sink.ensure_block_capacity(self.message.content.len())?;
                        let i = self.message.content.len();
                        self.message.content.push(ContentBlock::Thinking {
                            thinking: String::new(),
                            signature: None,
                            item_id: None,
                            is_summary: false,
                        });
                        self.active_text = Some(ActiveTextBlock::Thinking(i));
                        sink.push(AssistantMessageEvent::ThinkingStart { content_index: i });
                        i
                    }
                };
                if let Some(ContentBlock::Thinking { thinking, .. }) =
                    self.message.content.get_mut(idx)
                {
                    thinking.push_str(r_text);
                }
                sink.push(AssistantMessageEvent::ThinkingDelta {
                    content_index: idx,
                    delta: r_text.to_string(),
                });
            }

            // 2. Text content delta.
            if let Some(text_delta) = delta
                .get("content")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let idx = match self.active_text {
                    Some(ActiveTextBlock::Text(i)) => i,
                    _ => {
                        self.close_text_active(sink);
                        sink.ensure_block_capacity(self.message.content.len())?;
                        let i = self.message.content.len();
                        self.message.content.push(ContentBlock::Text {
                            text: String::new(),
                            phase: None,
                            item_id: None,
                            is_refusal: false,
                        });
                        self.active_text = Some(ActiveTextBlock::Text(i));
                        sink.push(AssistantMessageEvent::TextStart { content_index: i });
                        i
                    }
                };
                if let Some(ContentBlock::Text { text, .. }) = self.message.content.get_mut(idx) {
                    text.push_str(text_delta);
                }
                sink.push(AssistantMessageEvent::TextDelta {
                    content_index: idx,
                    delta: text_delta.to_string(),
                });
            }

            // 3. Refusal delta (kept in a separate block with `is_refusal: true`).
            if let Some(refusal) = delta
                .get("refusal")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                self.message.stop_reason = StopReason::Refusal;
                let idx = match self.active_text {
                    Some(ActiveTextBlock::Refusal(i)) => i,
                    _ => {
                        self.close_text_active(sink);
                        sink.ensure_block_capacity(self.message.content.len())?;
                        let i = self.message.content.len();
                        self.message.content.push(ContentBlock::Text {
                            text: String::new(),
                            phase: None,
                            item_id: None,
                            is_refusal: true,
                        });
                        self.active_text = Some(ActiveTextBlock::Refusal(i));
                        sink.push(AssistantMessageEvent::TextStart { content_index: i });
                        i
                    }
                };
                if let Some(ContentBlock::Text { text, .. }) = self.message.content.get_mut(idx) {
                    text.push_str(refusal);
                }
                sink.push(AssistantMessageEvent::TextDelta {
                    content_index: idx,
                    delta: refusal.to_string(),
                });
            }

            // 4. Tool call deltas (supports interleaved parallel tool calls indexed by `index`).
            if let Some(tool_calls) = delta
                .get("tool_calls")
                .and_then(|v| v.as_array())
                .filter(|arr| !arr.is_empty())
            {
                self.close_text_active(sink);
                for tc in tool_calls {
                    let explicit_index =
                        tc.get("index").and_then(|v| v.as_u64()).map(|v| v as usize);
                    let id_part = tc.get("id").and_then(|v| v.as_str());
                    let non_empty_id = id_part.filter(|s| !s.is_empty());
                    let alloc_next_wire_index = || -> Result<usize> {
                        if self.tool_call_slots.is_empty() {
                            Ok(0)
                        } else {
                            match self
                                .tool_call_slots
                                .keys()
                                .next_back()
                                .and_then(|&k| k.checked_add(1))
                            {
                                Some(next) => Ok(next),
                                None => (0usize..)
                                    .find(|cand| !self.tool_call_slots.contains_key(cand))
                                    .ok_or_else(|| {
                                        ProviderError::new(
                                            ProviderErrorKind::Protocol,
                                            "tool call index space exhausted",
                                        )
                                    }),
                            }
                        }
                    };
                    let wire_index = match explicit_index {
                        Some(idx) => {
                            let active_idx = self
                                .active_wire_by_explicit_index
                                .get(&idx)
                                .copied()
                                .unwrap_or(idx);
                            let collides_with_distinct_id = non_empty_id.is_some_and(|new_id| {
                                self.explicit_id_slots.contains(&active_idx)
                                    && self.tool_call_slots.get(&active_idx).is_some_and(
                                        |&content_idx| {
                                            matches!(
                                                self.message.content.get(content_idx),
                                                Some(ContentBlock::ToolCall { id, .. })
                                                    if !id.is_empty() && id != new_id
                                            )
                                        },
                                    )
                            });
                            if collides_with_distinct_id {
                                let next_wire = if let Some(&mapped) =
                                    non_empty_id.and_then(|id| self.tool_call_ids.get(id))
                                {
                                    mapped
                                } else {
                                    alloc_next_wire_index()?
                                };
                                self.active_wire_by_explicit_index.insert(idx, next_wire);
                                next_wire
                            } else {
                                active_idx
                            }
                        }
                        None => {
                            if let Some(new_id) = non_empty_id {
                                if let Some(&idx) = self.tool_call_ids.get(new_id) {
                                    idx
                                } else {
                                    alloc_next_wire_index()?
                                }
                            } else {
                                self.tool_call_slots
                                    .keys()
                                    .next_back()
                                    .copied()
                                    .unwrap_or(0)
                            }
                        }
                    };
                    let name_part = tc.pointer("/function/name").and_then(|v| v.as_str());
                    let args_part = tc.pointer("/function/arguments").and_then(|v| v.as_str());

                    let (content_idx, newly_created) = if let Some(&existing) =
                        self.tool_call_slots.get(&wire_index)
                    {
                        (existing, false)
                    } else {
                        sink.ensure_block_capacity(self.message.content.len())?;
                        let i = self.message.content.len();
                        let call_id = id_part
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    let preferred = format!("call_{wire_index}");
                                    let used = self.message.content.iter().any(|b| {
                                        matches!(b, ContentBlock::ToolCall { id, .. } if id == &preferred)
                                    });
                                    if !used {
                                        preferred
                                    } else {
                                        format!("call_{i}")
                                    }
                                });
                        let call_name = name_part.unwrap_or("").to_string();
                        self.message.content.push(ContentBlock::ToolCall {
                            id: call_id.clone(),
                            name: call_name.clone(),
                            arguments: Value::Null,
                            raw_arguments: String::new(),
                            parse_error: None,
                            incomplete: true,
                        });
                        self.tool_call_slots.insert(wire_index, i);
                        if let Some(id_str) = non_empty_id {
                            self.tool_call_ids.insert(id_str.to_string(), wire_index);
                            self.explicit_id_slots.insert(wire_index);
                        }
                        sink.push(AssistantMessageEvent::ToolCallStart {
                            content_index: i,
                            id: call_id,
                            name: call_name,
                        });
                        (i, true)
                    };

                    if let Some(ContentBlock::ToolCall {
                        id,
                        name,
                        raw_arguments,
                        ..
                    }) = self.message.content.get_mut(content_idx)
                    {
                        if !newly_created {
                            if let Some(id_str) = id_part.filter(|s| !s.is_empty()) {
                                *id = id_str.to_string();
                                self.tool_call_ids.insert(id_str.to_string(), wire_index);
                                self.explicit_id_slots.insert(wire_index);
                            }
                            if let Some(name_str) = name_part.filter(|s| !s.is_empty()) {
                                // Some compatible endpoints resend the full function name on every chunk.
                                if name.is_empty() {
                                    *name = name_str.to_string();
                                } else if name_str != name.as_str() {
                                    name.push_str(name_str);
                                }
                            }
                        }
                        if let Some(arg_delta) = args_part.filter(|s| !s.is_empty()) {
                            raw_arguments.push_str(arg_delta);
                            let partial = maybe_parse_partial_json(raw_arguments, arg_delta);
                            sink.push(AssistantMessageEvent::ToolCallDelta {
                                content_index: content_idx,
                                delta: arg_delta.to_string(),
                                partial_arguments: partial,
                            });
                        }
                    }
                }
            }
        }

        if self.saw_finish_reason {
            self.close_all_open(sink);
        }

        Ok(())
    }

    fn on_eof(&mut self, sink: &mut DecoderSink) -> Result<()> {
        self.close_all_open(sink);
        Ok(())
    }

    fn is_done(&self) -> bool {
        // Complete immediately on `[DONE]` (not `finish_reason`, so trailing `usage` chunks arrive).
        self.saw_done
    }

    fn accumulated_bytes(&self) -> usize {
        crate::adapters::common::message_content_bytes(&self.message)
    }

    fn block_count(&self) -> usize {
        self.message.content.len()
    }

    fn partial_message(&self) -> AssistantMessage {
        self.message.clone()
    }

    fn finish(self: Box<Self>) -> (AssistantMessage, bool) {
        let saw_terminal = self.saw_done || self.saw_finish_reason;
        (self.message, saw_terminal)
    }
}
