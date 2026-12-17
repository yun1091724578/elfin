//! Tier-0 pure contract types and deterministic FNV-1a fingerprints for `"context@1"`.

use crate::types::{
    CacheRetention, ContentBlock, Context, Message, ReasoningEffort, ToolChoice, ToolDefinition,
    Usage, UserContent, WireStreamOptions,
};
use serde::{Deserialize, Serialize};

/// Corin service key for the Tier-1 context projection/compaction plugin.
pub const CONTEXT_SERVICE_KEY: &str = "context@1";

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Persistent compaction checkpoint freezing a `<context_summary>` prefix so subsequent turns and
/// sessions preserve byte-identical KV prompt-cache prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionCheckpoint {
    /// Exclusive index into authoritative `SessionRecord.messages` covered by `summary`.
    pub covered_until: usize,
    /// Exclusive index into authoritative `SessionRecord.messages` up to which oversized
    /// `ToolResult` entries are deterministically folded (pinned watermark preventing per-turn
    /// sliding-window KV-cache invalidation).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub pruned_until: usize,
    /// Summarized prefix text rendered as a synthetic `<context_summary>` message.
    pub summary: String,
    #[serde(default)]
    pub created_at_ms: u64,
    /// Pinned `folded_result_min_bytes` threshold in effect when `pruned_until` was frozen,
    /// ensuring hot-reloading `folded_result_min_bytes` never mutates an already-frozen prefix
    /// and breaks provider KV-cache alignment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folded_min_bytes: Option<usize>,
}

/// Calibrated prompt-token checkpoint anchored by an actual upstream `Usage` report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageCheckpoint {
    pub measured_prompt_tokens: usize,
    /// Raw uncalibrated heuristic token estimate for the exact prompt that produced
    /// `measured_prompt_tokens`. Preserved across compactions (under the same `request_fingerprint`)
    /// so post-compaction turns retain tokenizer drift calibration even after exact-prefix anchors
    /// are invalidated by `covered_until` / `pruned_until` advances.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub heuristic_prompt_tokens: usize,
    pub authoritative_len: usize,
    pub covered_until: usize,
    pub pruned_until: usize,
    /// Compaction escalation level under which `measured_prompt_tokens` was observed.
    #[serde(default)]
    pub compaction_level: u32,
    pub request_fingerprint: u64,
    pub prefix_fingerprint: u64,
}

/// Attribution for a provider prompt KV-cache miss observed between consecutive turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptCacheMissCause {
    /// Expected miss caused by a compaction or recovery prefix rewrite initiated by the engine.
    Compaction,
    /// Expected miss caused by an inter-request idle gap exceeding upstream cache TTL.
    Idle,
    /// Unexpected miss with neither compaction nor idle expiry (potential prefix-drift regression).
    Unknown,
}

/// Stage selected by `context@1` when projecting authoritative session history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionStage {
    #[default]
    None,
    MicroPrune,
    HardCompact,
    OverflowShrink,
}

/// Telemetry metadata describing a `context@1` projection decision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionDecision {
    pub stage: CompactionStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_at: Option<usize>,
    pub tokens_before: usize,
    pub tokens_after: usize,
    /// Raw uncalibrated heuristic token estimate of the projected context (`messages + overhead`)
    /// recorded alongside `UsageCheckpoint` so drift calibration survives subsequent compactions.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub heuristic_tokens_after: usize,
    pub compaction_level: u32,
    /// Set to `true` when Stage 2 hard compaction fell back from an LLM summarizer to the
    /// deterministic prefix digest due to a non-cancellation error or empty summary.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub summarizer_degraded: bool,
}

/// Non-secret, cache-affecting subset of [`WireStreamOptions`] forwarded from `engine@1` to
/// `context@1` so Cache-Safe prefix-reusing summarization aligns byte-for-byte with the live
/// conversation's provider KV-cache envelope (never carries `api_key`, raw HTTP `headers`, or
/// opaque `extra_body`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextWireProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_reasoning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub cache_retention: CacheRetention,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
}

impl ContextWireProfile {
    /// Project only the non-secret cache-affecting options from a live [`WireStreamOptions`].
    pub fn from_wire_options(opts: &WireStreamOptions) -> Self {
        Self {
            reasoning_effort: opts.reasoning_effort,
            disable_reasoning: opts.disable_reasoning,
            temperature: opts.temperature,
            cache_retention: opts.cache_retention,
            cache_key: opts.cache_key.clone(),
        }
    }
}

/// Derive a deterministic, opaque 128-bit FNV-1a prefix-cache routing key (`elfin-<32hex>`) from
/// a session ID so neither `engine@1` nor `context@1` leaks raw session identifiers upstream and
/// both route Cache-Safe Fork requests into the exact same provider KV-cache bucket.
pub fn opaque_session_cache_key(session_id: &str) -> String {
    fn fnv1a_64_seeded(bytes: &[u8], seed: u64) -> u64 {
        let mut h = seed;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }
    let lo = fnv1a_64_seeded(session_id.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let hi = fnv1a_64_seeded(
        session_id.as_bytes(),
        0x8422_2325_cbf2_9ce4 ^ 0x9e37_79b9_7f4a_7c15,
    );
    format!("elfin-{hi:016x}{lo:016x}")
}

/// Sanitize a message slice in-place for bounded session-poisoning recovery:
/// - `strip_images`: replaces every `UserContent::Image` with a text placeholder;
/// - `strip_reasoning`: removes `Thinking` / `RedactedThinking` blocks from assistant messages,
///   preserving message alternation with a placeholder if a message becomes empty.
///
/// Tier-0 SSOT shared by both `engine@1` live turns and `context@1` Cache-Safe Fork requests so
/// recovered non-vision / non-reasoning sessions produce byte-identical sanitized wire messages.
pub fn sanitize_messages_for_recovery(
    messages: &mut [Message],
    strip_images: bool,
    strip_reasoning: bool,
) -> bool {
    if !strip_images && !strip_reasoning {
        return false;
    }
    let mut changed = false;
    for msg in messages {
        match msg {
            Message::User { content, .. } if strip_images => {
                for item in content.iter_mut() {
                    if matches!(item, UserContent::Image(_)) {
                        *item = UserContent::text("[image removed: rejected by provider API]");
                        changed = true;
                    }
                }
            }
            Message::ToolResult(tr) if strip_images => {
                for item in tr.content.iter_mut() {
                    if matches!(item, UserContent::Image(_)) {
                        *item = UserContent::text("[image removed: rejected by provider API]");
                        changed = true;
                    }
                }
            }
            Message::Assistant(asst) if strip_reasoning => {
                let before = asst.content.len();
                asst.content.retain(|b| {
                    !matches!(
                        b,
                        ContentBlock::Thinking { .. } | ContentBlock::RedactedThinking { .. }
                    )
                });
                if asst.content.len() != before {
                    changed = true;
                    if asst.content.is_empty() {
                        asst.content.push(ContentBlock::Text {
                            text: "[reasoning omitted]".to_string(),
                            phase: None,
                            item_id: None,
                            is_refusal: false,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    changed
}

/// Wire request for `"context@1::prepare"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextPrepareRequest {
    pub session_id: String,
    pub run_id: String,
    pub turn: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_context_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_max_output_tokens: Option<u32>,
    /// Whether the active target model is a reasoning model (guides summarizer reasoning
    /// suppression and token budgeting during hard compaction).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub model_reasoning: bool,
    /// Optional dedicated model alias used exclusively for compaction summarization calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summarizer_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    pub messages: Vec<Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_checkpoint: Option<CompactionCheckpoint>,
    #[serde(default)]
    pub tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    #[serde(default)]
    pub compaction_level: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_checkpoint: Option<UsageCheckpoint>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_images: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_reasoning: bool,
    /// Optional non-secret wire profile mirroring the live run's KV-cache envelope (reasoning
    /// effort, temperature, cache retention, and opaque cache key) for Cache-Safe summarization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_wire_profile: Option<ContextWireProfile>,
}

/// Wire response for `"context@1::prepare"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextPrepareResponse {
    pub context: Context,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_checkpoint: Option<CompactionCheckpoint>,
    #[serde(default)]
    pub decision: CompactionDecision,
    /// Optional token/USD usage billed by an LLM compaction summarizer during `prepare`/`on_overflow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summarizer_usage: Option<Usage>,
}

impl ContextPrepareResponse {
    /// Returns `true` when hard compaction fell back from an LLM summarizer to the deterministic
    /// prefix digest (SSOT delegated to `self.decision.summarizer_degraded`).
    pub fn summarizer_degraded(&self) -> bool {
        self.decision.summarizer_degraded
    }
}

/// Wire request for `"context@1::on_overflow"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextOverflowRequest {
    pub prepare: ContextPrepareRequest,
    pub attempt: u32,
}

/// Wire response for `"context@1::on_overflow"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextOverflowResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<ContextPrepareResponse>,
}

/// Wire request for `"context@1::estimate"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEstimateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<ToolDefinition>,
}

/// Wire response for `"context@1::estimate"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEstimateResponse {
    pub estimated_tokens: usize,
}

struct FnvHasher(u64);

impl FnvHasher {
    const OFFSET: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;

    fn new() -> Self {
        Self(Self::OFFSET)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }

    fn write_u64(&mut self, val: u64) {
        self.write_bytes(&val.to_le_bytes());
    }

    fn write_str(&mut self, s: &str) {
        self.write_u64(s.len() as u64);
        self.write_bytes(s.as_bytes());
    }

    fn write_json(&mut self, val: &serde_json::Value) {
        match val {
            serde_json::Value::Null => self.write_bytes(&[0]),
            serde_json::Value::Bool(b) => {
                self.write_bytes(&[1, u8::from(*b)]);
            }
            serde_json::Value::Number(n) => {
                self.write_bytes(&[2]);
                self.write_str(&n.to_string());
            }
            serde_json::Value::String(s) => {
                self.write_bytes(&[3]);
                self.write_str(s);
            }
            serde_json::Value::Array(arr) => {
                self.write_bytes(&[4]);
                self.write_u64(arr.len() as u64);
                for item in arr {
                    self.write_json(item);
                }
            }
            serde_json::Value::Object(map) => {
                self.write_bytes(&[5]);
                self.write_u64(map.len() as u64);
                for (k, v) in map {
                    self.write_str(k);
                    self.write_json(v);
                }
            }
        }
    }
}

/// Compute a deterministic content-addressed artifact ID (`art_<16hex>`) from `(tool_name, content)`.
///
/// Shared across Tier-1 `session@1` and `context@1` so folded `ToolResult` markers reference the
/// exact same stable pointer across turns without breaking provider KV-cache prefixes.
pub fn compute_artifact_id(tool_name: &str, content: &str) -> String {
    let mut h = FnvHasher::new();
    h.write_str(tool_name);
    h.write_bytes(&[0]);
    h.write_str(content);
    format!("art_{:016x}", h.0)
}

/// Compute a deterministic FNV-1a 64-bit fingerprint over the non-message request envelope.
pub fn context_request_fingerprint(
    model_alias: Option<&str>,
    system_prompt: Option<&str>,
    tools: &[ToolDefinition],
    strip_images: bool,
    strip_reasoning: bool,
) -> u64 {
    let mut h = FnvHasher::new();
    h.write_bytes(&[u8::from(strip_images), u8::from(strip_reasoning)]);
    match model_alias {
        Some(m) => {
            h.write_bytes(&[1]);
            h.write_str(m);
        }
        None => h.write_bytes(&[0]),
    }
    match system_prompt {
        Some(s) => {
            h.write_bytes(&[1]);
            h.write_str(s);
        }
        None => h.write_bytes(&[0]),
    }
    h.write_u64(tools.len() as u64);
    for t in tools {
        h.write_str(&t.name);
        h.write_str(&t.description);
        h.write_json(&t.parameters);
        h.write_bytes(&[match t.strict {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        }]);
    }
    h.0
}

/// Compute a deterministic FNV-1a 64-bit fingerprint over a message slice.
pub fn messages_prefix_fingerprint(messages: &[Message]) -> u64 {
    let mut h = FnvHasher::new();
    h.write_u64(messages.len() as u64);
    for msg in messages {
        match msg {
            Message::User {
                content, synthetic, ..
            } => {
                h.write_bytes(&[1, u8::from(*synthetic)]);
                h.write_u64(content.len() as u64);
                for item in content {
                    match item {
                        UserContent::Text { text } => {
                            h.write_bytes(&[1]);
                            h.write_str(text);
                        }
                        UserContent::Image(img) => {
                            h.write_bytes(&[2, u8::from(img.is_url)]);
                            h.write_str(&img.mime_type);
                            h.write_str(&img.data);
                        }
                    }
                }
            }
            Message::Assistant(asst) => {
                h.write_bytes(&[2]);
                h.write_u64(asst.content.len() as u64);
                for b in &asst.content {
                    match b {
                        ContentBlock::Text {
                            text, is_refusal, ..
                        } => {
                            h.write_bytes(&[1, u8::from(*is_refusal)]);
                            h.write_str(text);
                        }
                        ContentBlock::Thinking {
                            thinking,
                            signature,
                            is_summary,
                            ..
                        } => {
                            h.write_bytes(&[2, u8::from(*is_summary)]);
                            h.write_str(thinking);
                            h.write_str(signature.as_deref().unwrap_or(""));
                        }
                        ContentBlock::RedactedThinking { data } => {
                            h.write_bytes(&[3]);
                            h.write_str(data);
                        }
                        ContentBlock::ToolCall {
                            id,
                            name,
                            raw_arguments,
                            arguments,
                            ..
                        } => {
                            h.write_bytes(&[4]);
                            h.write_str(id);
                            h.write_str(name);
                            if !raw_arguments.is_empty() {
                                h.write_str(raw_arguments);
                            } else {
                                h.write_json(arguments);
                            }
                        }
                    }
                }
            }
            Message::ToolResult(tr) => {
                h.write_bytes(&[3, u8::from(tr.is_error)]);
                h.write_str(&tr.tool_call_id);
                h.write_str(&tr.tool_name);
                if let Some(check) = tr.check {
                    h.write_bytes(&[4]);
                    h.write_json(&serde_json::json!(check));
                }
                h.write_u64(tr.content.len() as u64);
                for item in &tr.content {
                    match item {
                        UserContent::Text { text } => {
                            h.write_bytes(&[1]);
                            h.write_str(text);
                        }
                        UserContent::Image(img) => {
                            h.write_bytes(&[2, u8::from(img.is_url)]);
                            h.write_str(&img.mime_type);
                            h.write_str(&img.data);
                        }
                    }
                }
                if !tr.context_blocks.is_empty() {
                    h.write_bytes(&[3]);
                    h.write_u64(tr.context_blocks.len() as u64);
                    for ctx in &tr.context_blocks {
                        h.write_str(ctx);
                    }
                }
            }
        }
    }
    h.0
}
