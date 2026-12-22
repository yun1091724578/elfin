use crate::adapters::common::{
    build_request_headers, join_url_path, resolve_tool_choice, ApiAdapter, AuthHeaderScheme,
    BuiltRequest, DecoderSink, SseDecoder,
};
use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::partial_json::{maybe_parse_partial_json, parse_final_tool_args};
use crate::secret::SecretString;
use crate::sse::SseEvent;
use crate::transform::{canonicalize_json, to_canonical_json_string, transform_messages};
use crate::types::{
    Api, AssistantMessage, AssistantMessageEvent, CacheRetention, ContentBlock, Context, Message,
    Model, StopReason, StreamOptions, ToolChoice, UserContent,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Adapter for Anthropic Messages API (`POST /v1/messages`).
///
/// Features:
/// - Preserves opaque `thinking.signature` and `redacted_thinking.data` across turns.
/// - Automatic prompt caching breakpoints (`cache_control`) on system prompt, last tool,
///   and final user/tool_result turn when `cache_retention != None`.
/// - Deterministic JSON key ordering for KV cache stability.
#[derive(Debug, Default, Clone)]
pub struct AnthropicAdapter;

impl ApiAdapter for AnthropicAdapter {
    fn api(&self) -> Api {
        Api::AnthropicMessages
    }

    fn build_request(
        &self,
        model: &Model,
        context: &Context,
        options: &StreamOptions,
        api_key: Option<&SecretString>,
    ) -> Result<BuiltRequest> {
        let url = {
            let suffix = if reqwest::Url::parse(&model.base_url)
                .map(|u| u.path().trim_end_matches('/').ends_with("/v1"))
                .unwrap_or_else(|_| model.base_url.trim_end_matches('/').ends_with("/v1"))
            {
                "messages"
            } else {
                "v1/messages"
            };
            join_url_path(&model.base_url, suffix, &["/v1/messages", "/messages"])
        };

        let headers = build_request_headers(
            AuthHeaderScheme::XApiKey,
            &[("anthropic-version", ANTHROPIC_VERSION)],
            model,
            options,
            api_key,
        )?;

        let cache_ctrl = cache_control_value(options.cache_retention);
        let transformed = transform_messages(&context.messages, model);

        // Anthropic requires strictly alternating `user` / `assistant` roles; consecutive
        // same-role messages (e.g. ToolResult followed by User, or Users separated by an
        // empty/errored Assistant message) are merged into a single message's content array.
        let mut wire_messages: Vec<Value> = Vec::new();
        let mut idx = 0;
        while idx < transformed.len() {
            match &transformed[idx] {
                Message::User { content, .. } => {
                    let blocks: Vec<Value> = content.iter().filter_map(encode_user_block).collect();
                    if blocks.is_empty() {
                        return Err(ProviderError::new(
                            ProviderErrorKind::BadRequest,
                            "Anthropic user message must contain at least one non-empty text or image block",
                        ));
                    }
                    push_or_merge_wire_message(&mut wire_messages, "user", blocks);
                    idx += 1;
                }
                Message::ToolResult(_) => {
                    let mut blocks: Vec<Value> = Vec::new();
                    while idx < transformed.len() {
                        if let Message::ToolResult(tr) = &transformed[idx] {
                            let mut content_blocks: Vec<Value> =
                                tr.content.iter().filter_map(encode_user_block).collect();
                            for ctx_block in &tr.context_blocks {
                                if !ctx_block.trim().is_empty() {
                                    content_blocks
                                        .push(json!({ "type": "text", "text": ctx_block }));
                                }
                            }
                            let mut obj = Map::new();
                            obj.insert(
                                "type".to_string(),
                                Value::String("tool_result".to_string()),
                            );
                            obj.insert(
                                "tool_use_id".to_string(),
                                Value::String(tr.tool_call_id.clone()),
                            );
                            if !content_blocks.is_empty() {
                                obj.insert("content".to_string(), Value::Array(content_blocks));
                            }
                            if tr.is_error {
                                obj.insert("is_error".to_string(), Value::Bool(true));
                            }
                            blocks.push(Value::Object(obj));
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    push_or_merge_wire_message(&mut wire_messages, "user", blocks);
                }
                Message::Assistant(asst) => {
                    let mut blocks: Vec<Value> = Vec::new();
                    for b in &asst.content {
                        match b {
                            ContentBlock::Thinking {
                                thinking,
                                signature,
                                ..
                            } => {
                                if options.disable_reasoning {
                                    continue;
                                }
                                if let Some(sig) = signature.as_deref().filter(|s| !s.is_empty()) {
                                    blocks.push(json!({
                                        "type": "thinking",
                                        "thinking": thinking,
                                        "signature": sig,
                                    }));
                                } else if !thinking.trim().is_empty() {
                                    blocks.push(json!({
                                        "type": "text",
                                        "text": thinking,
                                    }));
                                }
                            }
                            ContentBlock::RedactedThinking { data } => {
                                if options.disable_reasoning {
                                    continue;
                                }
                                blocks.push(json!({
                                    "type": "redacted_thinking",
                                    "data": data,
                                }));
                            }
                            ContentBlock::Text { text, .. } => {
                                if !text.trim().is_empty() {
                                    blocks.push(json!({
                                        "type": "text",
                                        "text": text,
                                    }));
                                }
                            }
                            ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                                ..
                            } => {
                                let input = if arguments.is_object() {
                                    canonicalize_json(arguments)
                                } else {
                                    json!({})
                                };
                                blocks.push(json!({
                                    "type": "tool_use",
                                    "id": id,
                                    "name": name,
                                    "input": input,
                                }));
                            }
                        }
                    }
                    if !blocks.is_empty() {
                        push_or_merge_wire_message(&mut wire_messages, "assistant", blocks);
                    }
                    idx += 1;
                }
            }
        }

        // Attach budget-aware sliding cache_control breakpoints (respecting Anthropic's
        // 4-breakpoint cap across system + tools + user turns) on up to the last 3 user turns.
        if let Some(cc) = &cache_ctrl {
            let has_system = context
                .system_prompt
                .as_deref()
                .is_some_and(|s| !s.is_empty());
            let has_tools = !context.tools.is_empty();
            let used_breakpoints = usize::from(has_system) + usize::from(has_tools);
            let msg_budget = 4usize.saturating_sub(used_breakpoints).min(3);
            let mut placed = 0usize;
            for msg in wire_messages.iter_mut().rev() {
                if placed >= msg_budget {
                    break;
                }
                if msg.get("role").and_then(|r| r.as_str()) != Some("user") {
                    continue;
                }
                let Some(arr) = msg.get_mut("content").and_then(|c| c.as_array_mut()) else {
                    continue;
                };
                let Some(last_block) = arr.last_mut().and_then(|b| b.as_object_mut()) else {
                    continue;
                };
                let block_type = last_block.get("type").and_then(Value::as_str);
                let empty_text = block_type == Some("text")
                    && last_block
                        .get("text")
                        .and_then(Value::as_str)
                        .is_some_and(str::is_empty);
                let cacheable = !matches!(block_type, Some("thinking" | "redacted_thinking"))
                    && !empty_text
                    && !last_block.contains_key("cache_control");
                if cacheable {
                    last_block.insert("cache_control".to_string(), cc.clone());
                    placed += 1;
                }
            }
        }

        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(model.id.clone()));
        body.insert("messages".to_string(), Value::Array(wire_messages));
        body.insert("stream".to_string(), Value::Bool(true));

        let adaptive = uses_adaptive_thinking(&model.id);
        let max_tokens = options.max_tokens.unwrap_or(model.max_tokens);
        let effective_effort = if options.disable_reasoning {
            None
        } else {
            options.reasoning_effort
        };
        if let Some(effort) = effective_effort {
            if adaptive {
                // Claude 4.6+ / 5+ adaptive thinking: never inflate caller's max_tokens,
                // and preserve native `xhigh` on 4.7+ / 5+ models.
                body.insert("thinking".to_string(), json!({ "type": "adaptive" }));
                body.insert(
                    "output_config".to_string(),
                    json!({
                        "effort": effort.as_anthropic_effort(supports_native_xhigh(&model.id))
                    }),
                );
            } else {
                // Manual extended thinking (`type: "enabled"`): strictly respect caller's max_tokens cap.
                let requested_budget = effort.anthropic_budget_tokens();
                if max_tokens <= 1_024 {
                    return Err(ProviderError::new(
                        ProviderErrorKind::BadRequest,
                        format!(
                            "Anthropic manual thinking requires max_tokens > 1024 (got {max_tokens})"
                        ),
                    ));
                }
                let min_output = (max_tokens / 4)
                    .clamp(1_024, 4_096)
                    .min(max_tokens.saturating_sub(1_024));
                let budget = requested_budget
                    .min(max_tokens.saturating_sub(min_output))
                    .max(1_024);
                body.insert(
                    "thinking".to_string(),
                    json!({
                        "type": "enabled",
                        "budget_tokens": budget,
                    }),
                );
            }
        }
        body.insert("max_tokens".to_string(), json!(max_tokens));

        if let Some(sys) = &context.system_prompt {
            if !sys.is_empty() {
                let mut sys_block = Map::new();
                sys_block.insert("type".to_string(), Value::String("text".to_string()));
                sys_block.insert("text".to_string(), Value::String(sys.clone()));
                if let Some(cc) = &cache_ctrl {
                    sys_block.insert("cache_control".to_string(), cc.clone());
                }
                body.insert(
                    "system".to_string(),
                    Value::Array(vec![Value::Object(sys_block)]),
                );
            }
        }

        if let Some(temp) = options.temperature {
            // Anthropic disallows explicit temperature when extended thinking is enabled.
            if effective_effort.is_none() {
                body.insert("temperature".to_string(), json!(temp));
            }
        }

        if !context.tools.is_empty() {
            let mut tools: Vec<Value> = context
                .tools
                .iter()
                .map(|t| {
                    let mut tool_obj = Map::new();
                    tool_obj.insert("name".to_string(), Value::String(t.name.clone()));
                    tool_obj.insert(
                        "description".to_string(),
                        Value::String(t.description.clone()),
                    );
                    tool_obj.insert("input_schema".to_string(), canonicalize_json(&t.parameters));
                    if let Some(strict) = t.strict {
                        tool_obj.insert("strict".to_string(), Value::Bool(strict));
                    }
                    Value::Object(tool_obj)
                })
                .collect();
            if let Some(cc) = &cache_ctrl {
                if let Some(last_tool) = tools.last_mut().and_then(|t| t.as_object_mut()) {
                    last_tool.insert("cache_control".to_string(), cc.clone());
                }
            }
            body.insert("tools".to_string(), Value::Array(tools));
        }

        if let Some(choice) = resolve_tool_choice(&context.tools, context.tool_choice.as_ref())? {
            // Manual extended thinking (`type: "enabled"`) rejects forced tool_choice;
            // adaptive thinking models have per-model support and are passed through.
            if effective_effort.is_some()
                && !adaptive
                && matches!(choice, ToolChoice::Required | ToolChoice::Tool { .. })
            {
                return Err(ProviderError::new(
                    ProviderErrorKind::BadRequest,
                    "Anthropic manual thinking (`type: \"enabled\"`) does not allow forced tool_choice (`required` or specific `tool`)",
                ));
            }
            let val = match choice {
                ToolChoice::Auto => json!({ "type": "auto" }),
                ToolChoice::None => json!({ "type": "none" }),
                ToolChoice::Required => json!({ "type": "any" }),
                ToolChoice::Tool { name } => json!({ "type": "tool", "name": name }),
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
        Box::new(AnthropicDecoder::new(model))
    }
}

fn push_or_merge_wire_message(wire_messages: &mut Vec<Value>, role: &str, mut blocks: Vec<Value>) {
    if let Some(last) = wire_messages.last_mut() {
        if last.get("role").and_then(|r| r.as_str()) == Some(role) {
            if let Some(arr) = last.get_mut("content").and_then(|c| c.as_array_mut()) {
                arr.append(&mut blocks);
                return;
            }
        }
    }
    wire_messages.push(json!({ "role": role, "content": blocks }));
}

/// Extract the `(major, minor)` version pair from any Claude model ID, regardless of
/// family name (`opus`, `sonnet`, `haiku`, `fable`, `mythos`, or future alphabetic families).
fn claude_version_pair(model_id: &str) -> Option<(u32, u32)> {
    let lower = model_id.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(['-', '.', '_', '/', ':', '@'])
        .filter(|s| !s.is_empty())
        .collect();
    // Only inspect tokens AFTER the `claude` token so region/endpoint prefixes like
    // `us-east-5/claude-sonnet-4-5` never misclassify the region number as a Claude major version.
    let claude_pos = tokens.iter().position(|&t| t == "claude")?;
    for (offset, tok) in tokens[claude_pos + 1..].iter().enumerate() {
        let idx = claude_pos + 1 + offset;
        if let Ok(major) = tok.parse::<u32>() {
            // Skip 8-digit date stamps like 20250514.
            if major >= 100 {
                continue;
            }
            // Accept any preceding alphabetic token (e.g. `claude`, `opus`, `sonnet`, `haiku`, `fable`, `mythos`).
            let prev = tokens.get(idx - 1).copied();
            if !prev.is_some_and(|p| p.chars().all(|c| c.is_ascii_alphabetic())) {
                continue;
            }
            let minor = tokens
                .get(idx + 1)
                .and_then(|m| m.parse::<u32>().ok())
                .filter(|&m| m < 100)
                .unwrap_or(0);
            return Some((major, minor));
        }
    }
    None
}

/// Returns `true` for Claude 4.6+ and all Claude 5+ models (including Fable, Mythos, Opus, Sonnet, Haiku).
fn uses_adaptive_thinking(model_id: &str) -> bool {
    matches!(claude_version_pair(model_id), Some((major, minor)) if major >= 5 || (major == 4 && minor >= 6))
}

/// Returns `true` for Claude models that natively support the `"xhigh"` effort level (4.7+ / 5+).
fn supports_native_xhigh(model_id: &str) -> bool {
    matches!(claude_version_pair(model_id), Some((major, minor)) if major >= 5 || (major == 4 && minor >= 7))
}

fn cache_control_value(retention: CacheRetention) -> Option<Value> {
    match retention {
        CacheRetention::None => None,
        CacheRetention::Short => Some(json!({ "type": "ephemeral" })),
        CacheRetention::Long => Some(json!({ "type": "ephemeral", "ttl": "1h" })),
    }
}

fn encode_user_block(part: &UserContent) -> Option<Value> {
    match part {
        UserContent::Text { text } => {
            if text.trim().is_empty() {
                None
            } else {
                Some(json!({ "type": "text", "text": text }))
            }
        }
        UserContent::Image(img) => {
            if img.is_url {
                Some(json!({
                    "type": "image",
                    "source": {
                        "type": "url",
                        "url": img.data,
                    }
                }))
            } else {
                Some(json!({
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": img.mime_type,
                        "data": img.data,
                    }
                }))
            }
        }
    }
}

struct AnthropicDecoder {
    model: Model,
    message: AssistantMessage,
    /// Maps Anthropic wire `index` -> `message.content` index.
    block_slots: BTreeMap<usize, usize>,
    closed_slots: BTreeMap<usize, bool>,
    /// Most recent `tool_use` slot that received `content_block_stop`, deferred until either
    /// a subsequent `content_block_start` arrives or `message_delta`/`message_stop` reveals
    /// whether the turn ended normally (`tool_use`) or was truncated (`max_tokens`).
    deferred_tool_slot: Option<usize>,
    saw_message_stop: bool,
}

impl AnthropicDecoder {
    fn new(model: &Model) -> Self {
        Self {
            message: AssistantMessage::empty_for(model),
            model: model.clone(),
            block_slots: BTreeMap::new(),
            closed_slots: BTreeMap::new(),
            deferred_tool_slot: None,
            saw_message_stop: false,
        }
    }

    fn finalize_open_blocks(&mut self, sink: &mut DecoderSink) {
        self.deferred_tool_slot = None;
        let truncated = matches!(
            self.message.stop_reason,
            StopReason::Length | StopReason::Refusal
        );
        let indices: Vec<usize> = (0..self.message.content.len()).collect();
        for idx in indices {
            if truncated
                && !self.closed_slots.get(&idx).copied().unwrap_or(false)
                && crate::adapters::common::mark_tool_call_truncated(&mut self.message.content, idx)
            {
                continue;
            }
            self.close_slot(idx, sink);
        }
    }

    fn close_slot(&mut self, content_idx: usize, sink: &mut DecoderSink) {
        if self
            .closed_slots
            .get(&content_idx)
            .copied()
            .unwrap_or(false)
        {
            return;
        }
        self.closed_slots.insert(content_idx, true);
        match self.message.content.get_mut(content_idx) {
            Some(ContentBlock::Text { text, .. }) => {
                sink.push(AssistantMessageEvent::TextEnd {
                    content_index: content_idx,
                    content: text.clone(),
                });
            }
            Some(ContentBlock::Thinking {
                thinking,
                signature,
                ..
            }) => {
                sink.push(AssistantMessageEvent::ThinkingEnd {
                    content_index: content_idx,
                    content: thinking.clone(),
                    signature: signature.clone(),
                });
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
}

impl SseDecoder for AnthropicDecoder {
    fn on_event(&mut self, event: &SseEvent, sink: &mut DecoderSink) -> Result<()> {
        let data = event.data.trim();
        if data.is_empty() {
            return Ok(());
        }

        let payload: Value = serde_json::from_str(data).map_err(|e| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                format!("invalid JSON in Anthropic SSE event: {e}"),
            )
        })?;

        let event_type = payload
            .get("type")
            .and_then(|v| v.as_str())
            .or(event.event.as_deref())
            .unwrap_or("");

        match event_type {
            "ping" => {}
            "message_start" => {
                if let Some(msg) = payload.get("message") {
                    if let Some(id) = msg.get("id").and_then(|v| v.as_str()) {
                        self.message.response_id = Some(id.to_string());
                    }
                    if let Some(usage) = msg.get("usage") {
                        self.message.usage.input = usage
                            .get("input_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        self.message.usage.cache_read = usage
                            .get("cache_read_input_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        self.message.usage.cache_write = usage
                            .get("cache_creation_input_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        self.message.usage.output = usage
                            .get("output_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        self.message.usage.total_tokens = self
                            .message
                            .usage
                            .input
                            .saturating_add(self.message.usage.output)
                            .saturating_add(self.message.usage.cache_read)
                            .saturating_add(self.message.usage.cache_write);
                        self.message.usage.compute_cost(&self.model.cost);
                    }
                }
            }
            "content_block_start" => {
                // A new content block started: any previously stopped `tool_use` block finished
                // before truncation and can be finalized immediately.
                if let Some(prev_idx) = self.deferred_tool_slot.take() {
                    self.close_slot(prev_idx, sink);
                }
                let wire_index =
                    payload.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let Some(cb) = payload.get("content_block") else {
                    return Ok(());
                };
                if let Some(&prev_idx) = self.block_slots.get(&wire_index) {
                    self.close_slot(prev_idx, sink);
                }
                sink.ensure_block_capacity(self.message.content.len())?;
                match cb.get("type").and_then(|v| v.as_str()) {
                    Some("text") => {
                        let initial = cb
                            .get("text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let idx = self.message.content.len();
                        self.message.content.push(ContentBlock::Text {
                            text: initial.clone(),
                            phase: None,
                            item_id: None,
                            is_refusal: false,
                        });
                        self.block_slots.insert(wire_index, idx);
                        sink.push(AssistantMessageEvent::TextStart { content_index: idx });
                        if !initial.is_empty() {
                            sink.push(AssistantMessageEvent::TextDelta {
                                content_index: idx,
                                delta: initial,
                            });
                        }
                    }
                    Some("thinking") => {
                        let initial = cb
                            .get("thinking")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let sig = cb
                            .get("signature")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let idx = self.message.content.len();
                        self.message.content.push(ContentBlock::Thinking {
                            thinking: initial.clone(),
                            signature: sig,
                            item_id: None,
                            is_summary: false,
                        });
                        self.block_slots.insert(wire_index, idx);
                        sink.push(AssistantMessageEvent::ThinkingStart { content_index: idx });
                        if !initial.is_empty() {
                            sink.push(AssistantMessageEvent::ThinkingDelta {
                                content_index: idx,
                                delta: initial,
                            });
                        }
                    }
                    Some("redacted_thinking") => {
                        let data = cb
                            .get("data")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let idx = self.message.content.len();
                        self.message
                            .content
                            .push(ContentBlock::RedactedThinking { data });
                        self.block_slots.insert(wire_index, idx);
                    }
                    Some("tool_use") => {
                        let idx = self.message.content.len();
                        let id = cb
                            .get("id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("toolu_{idx}"));
                        let name = cb
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        // Standard Anthropic streams send `"input": {}` on `content_block_start`
                        // followed by `input_json_delta` chunks. Only seed `raw_arguments` when a
                        // proxy/gateway delivers a non-empty inline `input` object upfront.
                        let initial_raw = cb
                            .get("input")
                            .and_then(|v| v.as_object())
                            .filter(|map| !map.is_empty())
                            .and_then(|_| to_canonical_json_string(cb.get("input")?).ok())
                            .unwrap_or_default();
                        self.message.content.push(ContentBlock::ToolCall {
                            id: id.clone(),
                            name: name.clone(),
                            arguments: Value::Null,
                            raw_arguments: initial_raw.clone(),
                            parse_error: None,
                            incomplete: true,
                        });
                        self.block_slots.insert(wire_index, idx);
                        sink.push(AssistantMessageEvent::ToolCallStart {
                            content_index: idx,
                            id,
                            name,
                        });
                        if !initial_raw.is_empty() {
                            let partial = maybe_parse_partial_json(&initial_raw, &initial_raw);
                            sink.push(AssistantMessageEvent::ToolCallDelta {
                                content_index: idx,
                                delta: initial_raw,
                                partial_arguments: partial,
                            });
                        }
                    }
                    _ => {}
                }
            }
            "content_block_delta" => {
                let wire_index =
                    payload.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let Some(&idx) = self.block_slots.get(&wire_index) else {
                    return Ok(());
                };
                if self.closed_slots.get(&idx).copied().unwrap_or(false) {
                    return Ok(());
                }
                let Some(delta) = payload.get("delta") else {
                    return Ok(());
                };
                match delta.get("type").and_then(|v| v.as_str()) {
                    Some("text_delta") => {
                        if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                            if !t.is_empty() {
                                if let Some(ContentBlock::Text { text, .. }) =
                                    self.message.content.get_mut(idx)
                                {
                                    text.push_str(t);
                                    sink.push(AssistantMessageEvent::TextDelta {
                                        content_index: idx,
                                        delta: t.to_string(),
                                    });
                                }
                            }
                        }
                    }
                    Some("thinking_delta") => {
                        if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                            if !t.is_empty() {
                                if let Some(ContentBlock::Thinking { thinking, .. }) =
                                    self.message.content.get_mut(idx)
                                {
                                    thinking.push_str(t);
                                    sink.push(AssistantMessageEvent::ThinkingDelta {
                                        content_index: idx,
                                        delta: t.to_string(),
                                    });
                                }
                            }
                        }
                    }
                    Some("signature_delta") => {
                        if let Some(sig) = delta.get("signature").and_then(|v| v.as_str()) {
                            if let Some(ContentBlock::Thinking { signature, .. }) =
                                self.message.content.get_mut(idx)
                            {
                                signature.get_or_insert_with(String::new).push_str(sig);
                            }
                        }
                    }
                    Some("input_json_delta") => {
                        if let Some(pj) = delta.get("partial_json").and_then(|v| v.as_str()) {
                            if !pj.is_empty() {
                                if let Some(ContentBlock::ToolCall { raw_arguments, .. }) =
                                    self.message.content.get_mut(idx)
                                {
                                    raw_arguments.push_str(pj);
                                    let partial = maybe_parse_partial_json(raw_arguments, pj);
                                    sink.push(AssistantMessageEvent::ToolCallDelta {
                                        content_index: idx,
                                        delta: pj.to_string(),
                                        partial_arguments: partial,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            "content_block_stop" => {
                let wire_index =
                    payload.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(&idx) = self.block_slots.get(&wire_index) {
                    if matches!(
                        self.message.content.get(idx),
                        Some(ContentBlock::ToolCall { .. })
                    ) {
                        // Anthropic sends `content_block_stop` BEFORE `message_delta(stop_reason)`.
                        // Defer `ToolCallEnd` until either another block starts or `message_stop`
                        // confirms the turn was not truncated by `max_tokens`.
                        if let Some(prev_idx) = self.deferred_tool_slot.replace(idx) {
                            if prev_idx != idx {
                                self.close_slot(prev_idx, sink);
                            }
                        }
                    } else {
                        self.close_slot(idx, sink);
                    }
                }
            }
            "message_delta" => {
                if let Some(reason) = payload
                    .pointer("/delta/stop_reason")
                    .and_then(|v| v.as_str())
                {
                    self.message.stop_reason = match reason {
                        "end_turn" | "stop_sequence" => StopReason::Stop,
                        "max_tokens" | "model_context_window_exceeded" => StopReason::Length,
                        "tool_use" => StopReason::ToolUse,
                        "pause_turn" => StopReason::PauseTurn,
                        "refusal" => StopReason::Refusal,
                        _ => StopReason::Stop,
                    };
                }
                if let Some(usage) = payload.get("usage") {
                    if let Some(out) = usage.get("output_tokens").and_then(|v| v.as_u64()) {
                        self.message.usage.output = out;
                    }
                    if let Some(inp) = usage.get("input_tokens").and_then(|v| v.as_u64()) {
                        self.message.usage.input = inp;
                    }
                    if let Some(cr) = usage
                        .get("cache_read_input_tokens")
                        .and_then(|v| v.as_u64())
                    {
                        self.message.usage.cache_read = cr;
                    }
                    if let Some(cw) = usage
                        .get("cache_creation_input_tokens")
                        .and_then(|v| v.as_u64())
                    {
                        self.message.usage.cache_write = cw;
                    }
                }
                self.message.usage.total_tokens = self
                    .message
                    .usage
                    .input
                    .saturating_add(self.message.usage.output)
                    .saturating_add(self.message.usage.cache_read)
                    .saturating_add(self.message.usage.cache_write);
                self.message.usage.compute_cost(&self.model.cost);
            }
            "message_stop" => {
                self.saw_message_stop = true;
                self.finalize_open_blocks(sink);
            }
            "error" => {
                let err_obj = payload.get("error").unwrap_or(&payload);
                return Err(ProviderError::from_sse_error_object(
                    err_obj,
                    "Anthropic SSE error event",
                ));
            }
            _ => {
                // Tolerate unknown future Anthropic events.
            }
        }

        Ok(())
    }

    fn on_eof(&mut self, sink: &mut DecoderSink) -> Result<()> {
        self.finalize_open_blocks(sink);
        Ok(())
    }

    fn is_done(&self) -> bool {
        self.saw_message_stop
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
        (self.message, self.saw_message_stop)
    }
}
