mod decoder;
mod events;

use decoder::OpenAiResponsesDecoder;

use crate::adapters::common::{
    build_request_headers, clean_cache_key, is_header_value_safe, join_url_path,
    resolve_tool_choice, ApiAdapter, AuthHeaderScheme, BuiltRequest, SseDecoder,
};
use crate::error::Result;
use crate::secret::SecretString;
use crate::transform::{canonicalize_json, to_canonical_json_string, transform_messages};
use crate::types::{
    Api, ContentBlock, Context, Message, Model, StreamOptions, ToolChoice, UserContent,
};
use serde_json::{json, Map, Value};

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
        let compat = model.compat.clone().unwrap_or_else(|| {
            let endpoint_preset = elfin_ir::catalog::lookup_provider_preset(&model.provider);
            elfin_ir::catalog::resolve_api_compat(
                endpoint_preset,
                "openai-responses",
                &model.base_url,
                &model.id,
            )
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default()
        });
        let omit_server_ids = compat.supports_store;
        let cache_key = clean_cache_key(options);
        let url = join_url_path(&model.base_url, "responses", &["/responses"]);
        let mut extra_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(key) = cache_key.filter(|k| is_header_value_safe(k)) {
            extra_headers.push(("session_id", key));
        }
        let headers = build_request_headers(
            AuthHeaderScheme::Bearer,
            &extra_headers,
            model,
            options,
            api_key,
        )?;

        let transformed = transform_messages(&context.messages, model);
        let is_official_openai_endpoint = elfin_ir::catalog::lookup_provider_preset("openai")
            .is_some_and(|spec| elfin_ir::catalog::matches_official_host(spec, &model.base_url));
        let last_user_pos = transformed
            .iter()
            .rposition(|msg| matches!(msg, Message::User { .. }));
        let last_real_user_pos = transformed
            .iter()
            .rposition(|msg| {
                matches!(
                    msg,
                    Message::User {
                        synthetic: false,
                        ..
                    }
                )
            })
            .or(last_user_pos);
        let per_turn_reasoning_only = matches!(
            compat.thinking_format,
            crate::types::ThinkingFormat::ReasoningContent
        );
        let mut seen_encrypted_reasoning_for_model = false;
        let mut observed_unencrypted_same_model_reasoning = false;
        for msg in &transformed {
            if let Message::Assistant(asst) = msg {
                if asst.api == Api::OpenAiResponses
                    && asst.provider == model.provider
                    && asst.model == model.id
                {
                    for block in &asst.content {
                        if let ContentBlock::Thinking { signature, .. } = block {
                            if signature.as_deref().is_some_and(|enc| !enc.is_empty()) {
                                seen_encrypted_reasoning_for_model = true;
                            } else {
                                observed_unencrypted_same_model_reasoning = true;
                            }
                        }
                    }
                }
            }
        }
        let observed_same_model_reasoning =
            seen_encrypted_reasoning_for_model || observed_unencrypted_same_model_reasoning;
        // Plaintext `reasoning_text` replay is enabled for non-encrypted Responses servers
        // (e.g. DeepSeek, vLLM, SGLang, OpenRouter open-weight models) or explicit
        // `ThinkingFormat::ReasoningContent`, never on official OpenAI stateless `store: false`
        // endpoints or conversations where this model already emits `encrypted_content`.
        let allow_plaintext_reasoning = !seen_encrypted_reasoning_for_model
            && (!is_official_openai_endpoint
                || matches!(
                    compat.thinking_format,
                    crate::types::ThinkingFormat::ReasoningContent
                ));

        let mut input_items: Vec<Value> = Vec::new();
        let mut last_msg_group: Option<(&str, Option<&str>)> = None;

        for (msg_idx, msg) in transformed.iter().enumerate() {
            match msg {
                Message::User { content, .. } => {
                    last_msg_group = None;
                    let parts: Vec<Value> = content
                        .iter()
                        .map(|c| match c {
                            UserContent::Text { text } => {
                                json!({ "type": "input_text", "text": text })
                            }
                            UserContent::Image(img) if compat.supports_image_input => {
                                let url = if img.is_url {
                                    img.data.clone()
                                } else {
                                    format!("data:{};base64,{}", img.mime_type, img.data)
                                };
                                json!({ "type": "input_image", "image_url": url })
                            }
                            UserContent::Image(img) => {
                                json!({
                                    "type": "input_text",
                                    "text": format!(
                                        "[image: {} (omitted: model/endpoint does not support image input)]",
                                        img.mime_type
                                    )
                                })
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
                    let in_active_user_turn = last_user_pos.is_none_or(|u| msg_idx > u);
                    let in_active_real_user_turn = last_real_user_pos.is_none_or(|u| msg_idx > u);
                    let same_responses_model = asst.api == Api::OpenAiResponses
                        && asst.provider == model.provider
                        && asst.model == model.id;
                    let asst_has_tool_calls = asst.content.iter().any(|b| {
                        matches!(
                            b,
                            ContentBlock::ToolCall {
                                incomplete: false,
                                ..
                            }
                        )
                    });
                    for block in &asst.content {
                        match block {
                            ContentBlock::Thinking {
                                thinking,
                                signature,
                                item_id,
                                is_summary,
                            } => {
                                if options.disable_reasoning {
                                    continue;
                                }
                                if let Some(enc) = signature.as_deref().filter(|s| !s.is_empty()) {
                                    if per_turn_reasoning_only && !in_active_real_user_turn {
                                        // DeepSeek / vLLM `ReasoningContent` models drop prior-turn
                                        // reasoning server-side; omitting it before the latest real
                                        // user turn avoids wire bloat and aligns prompt estimation
                                        // while keeping active-turn reasoning intact for tool loops.
                                        continue;
                                    }
                                    let mut r_obj = Map::new();
                                    r_obj.insert(
                                        "type".to_string(),
                                        Value::String("reasoning".to_string()),
                                    );
                                    if !omit_server_ids {
                                        if let Some(id) =
                                            item_id.as_deref().filter(|s| !s.is_empty())
                                        {
                                            r_obj.insert(
                                                "id".to_string(),
                                                Value::String(id.to_string()),
                                            );
                                        }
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
                                    last_msg_group = None;
                                    input_items.push(Value::Object(r_obj));
                                } else if !*is_summary
                                    && allow_plaintext_reasoning
                                    && in_active_user_turn
                                    && same_responses_model
                                    && asst_has_tool_calls
                                    && !thinking.is_empty()
                                {
                                    // Protocol-level self-consistency for plaintext Responses
                                    // servers (Open Responses / vLLM / SGLang / DeepSeek):
                                    // preserve raw `reasoning_text` across the active user turn's
                                    // tool-call chain without hardcoding model names.
                                    let mut r_obj = Map::new();
                                    r_obj.insert(
                                        "type".to_string(),
                                        Value::String("reasoning".to_string()),
                                    );
                                    if !omit_server_ids {
                                        if let Some(id) =
                                            item_id.as_deref().filter(|s| !s.is_empty())
                                        {
                                            r_obj.insert(
                                                "id".to_string(),
                                                Value::String(id.to_string()),
                                            );
                                        }
                                    }
                                    r_obj.insert(
                                        "content".to_string(),
                                        json!([{ "type": "reasoning_text", "text": thinking }]),
                                    );
                                    r_obj.insert("summary".to_string(), Value::Array(Vec::new()));
                                    last_msg_group = None;
                                    input_items.push(Value::Object(r_obj));
                                }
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
                                        if last_msg_group == Some((id, phase.as_deref())) {
                                            if let Some(Value::Object(prev)) =
                                                input_items.last_mut()
                                            {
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
                                            if !omit_server_ids {
                                                msg_obj.insert(
                                                    "id".to_string(),
                                                    Value::String(id.to_string()),
                                                );
                                            }
                                            msg_obj.insert(
                                                "status".to_string(),
                                                Value::String("completed".to_string()),
                                            );
                                            msg_obj.insert(
                                                "content".to_string(),
                                                Value::Array(vec![part_json]),
                                            );
                                            last_msg_group = Some((id, phase.as_deref()));
                                        } else if *is_refusal {
                                            msg_obj.insert(
                                                "content".to_string(),
                                                Value::Array(vec![part_json]),
                                            );
                                            last_msg_group = None;
                                        } else {
                                            msg_obj.insert(
                                                "content".to_string(),
                                                Value::String(text.clone()),
                                            );
                                            last_msg_group = None;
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
                                    to_canonical_json_string(arguments)
                                        .unwrap_or_else(|_| "{}".to_string())
                                } else {
                                    "{}".to_string()
                                };
                                last_msg_group = None;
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
                    last_msg_group = None;
                    let has_image = compat.supports_image_input
                        && tr
                            .content
                            .iter()
                            .any(|c| matches!(c, UserContent::Image(_)));
                    let output_val = if has_image {
                        let mut items: Vec<Value> = tr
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
                        for ctx_block in &tr.context_blocks {
                            if !ctx_block.trim().is_empty() {
                                items.push(json!({ "type": "input_text", "text": ctx_block }));
                            }
                        }
                        Value::Array(items)
                    } else {
                        let mut parts: Vec<String> = tr
                            .content
                            .iter()
                            .map(|c| match c {
                                UserContent::Text { text } => text.clone(),
                                UserContent::Image(img) => format!(
                                    "[image: {} (omitted: model/endpoint does not support image input)]",
                                    img.mime_type
                                ),
                            })
                            .collect();
                        for ctx_block in &tr.context_blocks {
                            if !ctx_block.trim().is_empty() {
                                parts.push(ctx_block.clone());
                            }
                        }
                        Value::String(parts.join("\n"))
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
        if let Some(key) = cache_key {
            body.insert(
                "prompt_cache_key".to_string(),
                Value::String(key.to_string()),
            );
        }

        if let Some(sys) = &context.system_prompt {
            if !sys.is_empty() {
                body.insert("instructions".to_string(), Value::String(sys.clone()));
            }
        }
        let reasoning_active =
            !options.disable_reasoning && (model.reasoning || options.reasoning_effort.is_some());
        let emit_minimal_reasoning =
            options.disable_reasoning && model.reasoning && compat.supports_reasoning_effort;
        let known_model = elfin_ir::catalog::lookup_known_model(&model.id);
        let catalog_supports_temperature = known_model.is_none_or(|spec| spec.supports_temperature);
        let catalog_known_non_reasoning = known_model.is_some_and(|spec| !spec.reasoning);
        let effective_supports_temperature =
            compat.supports_temperature && catalog_supports_temperature;
        if let Some(temp) = options.temperature {
            // Fixed-temperature endpoints and OpenAI reasoning models reject explicit `temperature`,
            // including when `disable_reasoning` lowers reasoning effort to `"low"`.
            if effective_supports_temperature && !reasoning_active && !emit_minimal_reasoning {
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
        } else if emit_minimal_reasoning {
            // Omitting `"reasoning"` on OpenAI reasoning models (`o3`/`gpt-5`) defaults upstream
            // to `"medium"` effort; emit minimal `"low"` effort without `"summary"` or `"include"`.
            body.insert("reasoning".to_string(), json!({ "effort": "low" }));
        } else if !options.disable_reasoning
            && observed_same_model_reasoning
            && !catalog_known_non_reasoning
        {
            // Uncataloged reasoning model called without explicit `--reasoning` already produced a
            // reasoning item in this session: request ciphertext on subsequent stateless turns
            // (including after compaction drops earlier unencrypted turns) without sending
            // unsolicited `reasoning.summary` that non-reasoning models reject.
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
                        obj.insert("strict".to_string(), Value::Bool(t.strict.unwrap_or(false)));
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
