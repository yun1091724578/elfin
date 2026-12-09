use crate::types::{
    Api, AssistantMessage, ContentBlock, Message, Model, StopReason, ToolResultMessage, UserContent,
};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Zero-copy streaming serializer wrapper that emits any `serde_json::Value` with all nested
/// object keys sorted deterministically in lexicographical order, without cloning strings or
/// building a second `Value` DOM.
pub struct CanonicalJson<'a>(pub &'a Value);

impl Serialize for CanonicalJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(map) => {
                let mut entries: Vec<(&str, &Value)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_unstable_by_key(|(k, _)| *k);
                let mut m = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    m.serialize_entry(k, &CanonicalJson(v))?;
                }
                m.end()
            }
            Value::Array(arr) => {
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for item in arr {
                    seq.serialize_element(&CanonicalJson(item))?;
                }
                seq.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// Serialize a `serde_json::Value` directly into canonical key-sorted JSON bytes without
/// constructing an intermediate cloned `Value` tree.
pub fn to_canonical_json_vec(value: &Value) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&CanonicalJson(value))
}

/// Serialize a `serde_json::Value` directly into a canonical key-sorted JSON string without
/// constructing an intermediate cloned `Value` tree.
pub fn to_canonical_json_string(value: &Value) -> serde_json::Result<String> {
    serde_json::to_string(&CanonicalJson(value))
}

/// Recursively canonicalize a `serde_json::Value` so that all JSON object keys
/// are sorted deterministically (`BTreeMap` order). This prevents non-deterministic
/// tool schema or payload serialization from invalidating KV prompt caches.
///
/// For wire serialization hot paths, prefer [`to_canonical_json_vec`] or
/// [`to_canonical_json_string`] to avoid allocating a second DOM tree.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Normalize a `tool_call_id` to satisfy target wire-protocol constraints:
/// - Anthropic requires `[a-zA-Z0-9_-]+` (max 64 chars)
/// - OpenAI Completions / Responses require non-empty IDs (max 40..64 chars)
pub fn normalize_tool_call_id(id: &str, target_api: &Api) -> String {
    let max_len = match target_api {
        Api::AnthropicMessages => 64,
        Api::OpenAiCompletions => 40,
        Api::OpenAiResponses => 64,
        Api::Custom(_) => 64,
    };

    let mut sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();

    if sanitized.is_empty() {
        sanitized.push_str("call_0");
    }
    if sanitized.len() > max_len {
        let hash = fnv1a_32(id.as_bytes());
        let suffix = format!("_{hash:08x}");
        let prefix_len = max_len.saturating_sub(suffix.len());
        sanitized.truncate(prefix_len);
        sanitized.push_str(&suffix);
    }
    sanitized
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Transform conversation history for `target_model`, enabling lossless same-provider
/// replay and safe mid-session cross-provider handoffs (modeled after `pi-ai`).
///
/// Guarantees:
/// 1. Drops aborted, errored, or completely empty assistant messages so they never
///    pollute context or trigger 400s.
/// 2. Preserves opaque thinking signatures / redacted_thinking / item_ids / phase when
///    staying on the same `(api, provider, model)`; converts foreign thinking blocks into
///    plain text (or drops redacted/empty ones) when switching providers/models.
/// 3. Assigns collision-free `tool_call_id`s and matches `ToolResult`s strictly by the
///    **original** call ID in the active tool batch before applying the mapped target ID —
///    so a discarded call's result can never be misattributed to a retained call after
///    character normalization.
/// 4. Synthesizes error `ToolResult` entries for any orphaned `ToolCall` that has no
///    matching `ToolResult` before the next user/assistant turn.
pub fn transform_messages(messages: &[Message], target_model: &Model) -> Vec<Message> {
    let mut used_ids: HashSet<String> = HashSet::new();
    let max_id_len = match target_model.api {
        Api::OpenAiCompletions => 40,
        _ => 64,
    };

    struct PendingToolCall {
        target_id: String,
        tool_name: String,
        matched: bool,
        ambiguous_result: bool,
    }

    let mut result: Vec<Message> = Vec::with_capacity(messages.len());
    // Active tool batch from the most recent retained Assistant message.
    // Track each target call individually AND preserve pre-filtering original ID counts
    // (including incomplete tool calls that were dropped) so an incomplete call's result
    // can never be misattributed to a completed call that shared the same original ID.
    let mut pending_batch: Vec<PendingToolCall> = Vec::new();
    let mut batch_orig_indices: HashMap<String, Vec<usize>> = HashMap::new();
    let mut batch_raw_orig_counts: HashMap<String, usize> = HashMap::new();
    let mut batch_raw_orig_name_counts: HashMap<(String, String), usize> = HashMap::new();

    let flush_orphans =
        |result: &mut Vec<Message>,
         pending: &mut Vec<PendingToolCall>,
         orig_indices: &mut HashMap<String, Vec<usize>>,
         raw_orig_counts: &mut HashMap<String, usize>,
         raw_orig_name_counts: &mut HashMap<(String, String), usize>| {
            for call in pending.drain(..) {
                if !call.matched {
                    let err_text = if call.ambiguous_result {
                        "Ambiguous tool result: duplicate tool_call_id could not be uniquely matched"
                    } else {
                        "No result provided"
                    };
                    result.push(Message::ToolResult(ToolResultMessage {
                        tool_call_id: call.target_id,
                        tool_name: call.tool_name,
                        content: vec![UserContent::text(err_text)],
                        is_error: true,
                        timestamp: crate::types::now_ms(),
                    }));
                }
            }
            orig_indices.clear();
            raw_orig_counts.clear();
            raw_orig_name_counts.clear();
        };

    for msg in messages {
        match msg {
            Message::User { .. } => {
                flush_orphans(
                    &mut result,
                    &mut pending_batch,
                    &mut batch_orig_indices,
                    &mut batch_raw_orig_counts,
                    &mut batch_raw_orig_name_counts,
                );
                result.push(msg.clone());
            }
            Message::ToolResult(tr) => {
                // Match strictly against the active retained batch's ORIGINAL call IDs.
                // Never normalize unmatched IDs and accidentally bind them to another call.
                if let Some(indices) = batch_orig_indices.get(&tr.tool_call_id) {
                    let raw_count = batch_raw_orig_counts
                        .get(&tr.tool_call_id)
                        .copied()
                        .unwrap_or(indices.len());
                    if raw_count == 1 && indices.len() == 1 {
                        let idx = indices[0];
                        if !pending_batch[idx].matched {
                            pending_batch[idx].matched = true;
                            let mut cloned = tr.clone();
                            cloned.tool_call_id = pending_batch[idx].target_id.clone();
                            result.push(Message::ToolResult(cloned));
                        }
                    } else if raw_count > 1 {
                        // Duplicate original ID in the raw batch (even if some colliding calls
                        // were incomplete and filtered out): must disambiguate via `tool_name`.
                        let raw_name_count = if tr.tool_name.is_empty() {
                            0
                        } else {
                            batch_raw_orig_name_counts
                                .get(&(tr.tool_call_id.clone(), tr.tool_name.clone()))
                                .copied()
                                .unwrap_or(0)
                        };
                        if !tr.tool_name.is_empty() && raw_name_count == 1 {
                            // Uniquely identifies one raw call: match if retained, or drop cleanly
                            // if it belonged to a filtered-out incomplete call.
                            if let Some(&idx) = indices
                                .iter()
                                .find(|&&idx| pending_batch[idx].tool_name == tr.tool_name)
                            {
                                if !pending_batch[idx].matched {
                                    pending_batch[idx].matched = true;
                                    let mut cloned = tr.clone();
                                    cloned.tool_call_id = pending_batch[idx].target_id.clone();
                                    result.push(Message::ToolResult(cloned));
                                }
                            }
                        } else if raw_name_count > 1 {
                            // Multiple raw calls (retained or incomplete) shared both orig_id &
                            // tool_name: genuinely ambiguous -> mark matching retained calls.
                            for &idx in indices {
                                if pending_batch[idx].tool_name == tr.tool_name
                                    && !pending_batch[idx].matched
                                {
                                    pending_batch[idx].ambiguous_result = true;
                                }
                            }
                        } else if tr.tool_name.is_empty() {
                            // Duplicate orig_id with empty tool_name cannot be disambiguated.
                            for &idx in indices {
                                if !pending_batch[idx].matched {
                                    pending_batch[idx].ambiguous_result = true;
                                }
                            }
                        }
                    }
                }
            }
            Message::Assistant(asst) => {
                // Skip errored, aborted, or completely empty assistant messages WITHOUT flushing
                // an active tool batch from an earlier valid assistant turn.
                if matches!(asst.stop_reason, StopReason::Error | StopReason::Aborted)
                    || asst.is_completely_empty()
                {
                    continue;
                }

                let same_model = asst.api == target_model.api
                    && asst.provider == target_model.provider
                    && asst.model == target_model.id;

                let mut transformed_blocks = Vec::with_capacity(asst.content.len());
                let mut new_batch: Vec<PendingToolCall> = Vec::new();
                let mut new_orig_indices: HashMap<String, Vec<usize>> = HashMap::new();
                let mut new_raw_orig_counts: HashMap<String, usize> = HashMap::new();
                let mut new_raw_orig_name_counts: HashMap<(String, String), usize> = HashMap::new();

                for block in &asst.content {
                    match block {
                        ContentBlock::Text {
                            text,
                            phase,
                            item_id,
                            is_refusal,
                        } => {
                            if !text.is_empty() {
                                transformed_blocks.push(ContentBlock::Text {
                                    text: text.clone(),
                                    phase: if same_model { phase.clone() } else { None },
                                    item_id: if same_model { item_id.clone() } else { None },
                                    is_refusal: *is_refusal,
                                });
                            }
                        }
                        ContentBlock::Thinking {
                            thinking,
                            signature,
                            item_id,
                        } => {
                            if same_model {
                                transformed_blocks.push(ContentBlock::Thinking {
                                    thinking: thinking.clone(),
                                    signature: signature.clone(),
                                    item_id: item_id.clone(),
                                });
                            } else if !thinking.trim().is_empty() {
                                transformed_blocks.push(ContentBlock::Text {
                                    text: thinking.clone(),
                                    phase: None,
                                    item_id: None,
                                    is_refusal: false,
                                });
                            }
                        }
                        ContentBlock::RedactedThinking { data } => {
                            if same_model && !data.is_empty() {
                                transformed_blocks
                                    .push(ContentBlock::RedactedThinking { data: data.clone() });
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
                            // Record pre-filtering ID/name counts BEFORE skipping incomplete calls.
                            *new_raw_orig_counts.entry(id.clone()).or_insert(0) += 1;
                            *new_raw_orig_name_counts
                                .entry((id.clone(), name.clone()))
                                .or_insert(0) += 1;

                            // Never replay incomplete/truncated tool calls as valid function calls
                            // or synthesize `No result provided` for them.
                            if *incomplete {
                                continue;
                            }
                            let base_normalized = if same_model {
                                id.clone()
                            } else {
                                normalize_tool_call_id(id, &target_model.api)
                            };
                            let target_id =
                                allocate_unique_id(&base_normalized, max_id_len, &mut used_ids);
                            let idx = new_batch.len();
                            new_batch.push(PendingToolCall {
                                target_id: target_id.clone(),
                                tool_name: name.clone(),
                                matched: false,
                                ambiguous_result: false,
                            });
                            new_orig_indices.entry(id.clone()).or_default().push(idx);
                            transformed_blocks.push(ContentBlock::ToolCall {
                                id: target_id,
                                name: name.clone(),
                                arguments: canonicalize_json(arguments),
                                raw_arguments: raw_arguments.clone(),
                                parse_error: parse_error.clone(),
                                incomplete: false,
                            });
                        }
                    }
                }

                // If transformation left no blocks (e.g. only redacted thinking or incomplete
                // tool calls), treat as skipped without disturbing any active tool batch.
                if transformed_blocks.is_empty() {
                    continue;
                }

                // Confirmed entering a new valid assistant turn: flush orphans from prior batch.
                flush_orphans(
                    &mut result,
                    &mut pending_batch,
                    &mut batch_orig_indices,
                    &mut batch_raw_orig_counts,
                    &mut batch_raw_orig_name_counts,
                );
                pending_batch = new_batch;
                batch_orig_indices = new_orig_indices;
                batch_raw_orig_counts = new_raw_orig_counts;
                batch_raw_orig_name_counts = new_raw_orig_name_counts;

                let mut cloned: AssistantMessage = asst.clone();
                cloned.content = transformed_blocks;
                result.push(Message::Assistant(cloned));
            }
        }
    }

    flush_orphans(
        &mut result,
        &mut pending_batch,
        &mut batch_orig_indices,
        &mut batch_raw_orig_counts,
        &mut batch_raw_orig_name_counts,
    );

    result
}

fn allocate_unique_id(base: &str, max_len: usize, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut counter = 2u32;
    loop {
        let suffix = format!("_{counter}");
        let prefix_len = max_len.saturating_sub(suffix.len());
        let mut end = prefix_len.min(base.len());
        while end > 0 && !base.is_char_boundary(end) {
            end -= 1;
        }
        let mut candidate = base[..end].to_string();
        candidate.push_str(&suffix);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        counter += 1;
    }
}
