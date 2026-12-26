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
    /// Pinned Stage-1 active-skill preservation state in effect when `pruned_until` was frozen,
    /// ensuring hot-toggling `preserve_active_skills` or extreme `compaction_level >= 2` folding
    /// never silently unfolds already-pruned skill results on the next turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_skills_frozen: Option<bool>,
}

/// Pure Tier-0 overlay text attached onto `<context_summary>` checkpoint messages inside
/// `context@1` (e.g. live-verified `<available_skills>` + `<restored_active_skills>` resolved by
/// `engine@1`), keeping `context@1` zero-dependency on peer Tier-1 services while unifying token
/// budgeting, `UsageCheckpoint` calibration, Cache-Safe Fork prefix alignment, and overflow drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointOverlay {
    pub text: String,
    /// Deterministic fingerprint identifying this overlay payload so `UsageCheckpoint` and
    /// `PromptCacheTelemetry` immediately recognize overlay updates without inspecting prose.
    pub fingerprint: String,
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
    /// Optional fingerprint of the active [`CheckpointOverlay`] attached onto `messages[0]` when
    /// `measured_prompt_tokens` was observed, invalidating Tier-1 exact calibration whenever the
    /// overlay changes (e.g. skill reload/revocation or overflow drop).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_fingerprint: Option<String>,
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

/// Resolved compaction thresholds computed by `context@1` (honoring both model window limits
/// and explicit `ContextPolicyConfig` overrides) and reported back on [`CompactionDecision`] so
/// `engine@1` schedules turn-boundary compaction against the exact same SSOT budgets (ADR 0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionThresholds {
    pub trigger_tokens: usize,
    pub force_tokens: usize,
    pub satisfied_tokens: usize,
    pub target_tokens: usize,
}

impl From<ModelCompactionLines> for CompactionThresholds {
    fn from(lines: ModelCompactionLines) -> Self {
        Self {
            trigger_tokens: lines.trigger_tokens,
            force_tokens: lines.force_tokens,
            satisfied_tokens: lines.satisfied_tokens,
            target_tokens: lines.target_tokens,
        }
    }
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
    /// Resolved `context@1` thresholds active during this projection (`None` for pass-through or
    /// third-party policies that omit threshold telemetry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thresholds: Option<CompactionThresholds>,
    /// Set to `true` when a turn-boundary compaction request (`boundary_compaction == true`) was
    /// skipped solely because no older completed user turn existed before the protected newest
    /// turn yet — telling `engine@1` to clear `pending` WITHOUT suspending future boundary passes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub boundary_deferred: bool,
}

/// Four ordered model-derived compaction thresholds (modeled on iCode `budgets.py`), spaced an
/// eighth of `trigger_tokens` apart:
/// - `target_tokens` (`5/8 * trigger`): post-compaction stop goal;
/// - `satisfied_tokens` (`6/8 * trigger`): escalation gate & turn-boundary re-arm line;
/// - `force_tokens` (`7/8 * trigger`): turn-boundary high-water mark (turns ending above this line
///   book a turn-boundary compaction pass for the start of the next user turn);
/// - `trigger_tokens` (`8/8`): mid-turn hard compaction trigger (`min(80% * window, window -
///   reserved_output - safety_margin)`, floor-clamped at 30% for tiny windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelCompactionLines {
    pub usable_tokens: usize,
    pub trigger_tokens: usize,
    pub force_tokens: usize,
    pub satisfied_tokens: usize,
    pub target_tokens: usize,
}

/// Derive the four ordered compaction thresholds from `(context_window, max_output_tokens)`.
///
/// Tier-0 SSOT shared by `context@1` and `engine@1` so turn-boundary booking (`> force_tokens`),
/// re-arming (`<= satisfied_tokens`), and compaction target sizing (`target_tokens`) never drift.
pub fn derive_model_compaction_lines(
    model_context_window: u32,
    model_max_output_tokens: Option<u32>,
) -> ModelCompactionLines {
    const TRIGGER_WINDOW_PERCENT: usize = 80;
    const SAFETY_MARGIN_PERCENT: usize = 5;
    const SAFETY_MARGIN_MIN_TOKENS: usize = 5_000;
    const DEFAULT_RESERVED_OUTPUT_TOKENS: usize = 8_192;

    let win = (model_context_window as usize).max(1);
    let reserved_out = model_max_output_tokens
        .filter(|&m| m > 0)
        .map_or(DEFAULT_RESERVED_OUTPUT_TOKENS, |m| m as usize)
        .min(win / 4);
    let usable = win.saturating_sub(reserved_out).max(1);
    let safety_margin = ((win * SAFETY_MARGIN_PERCENT).div_ceil(100))
        .max(SAFETY_MARGIN_MIN_TOKENS)
        .min(usable / 4);
    let window_trigger = ((win * TRIGGER_WINDOW_PERCENT) / 100).max(1);
    let headroom_trigger = usable.saturating_sub(safety_margin).max(1);
    let trigger = window_trigger.min(headroom_trigger).max(1).min(win);
    let force = ((7 * trigger + 4) / 8)
        .min(trigger.saturating_sub(1))
        .max(1)
        .min(trigger);
    let satisfied = ((6 * trigger + 4) / 8).min(force).max(1);
    let target = ((5 * trigger + 4) / 8).min(satisfied).max(1);
    ModelCompactionLines {
        usable_tokens: usable,
        trigger_tokens: trigger,
        force_tokens: force,
        satisfied_tokens: satisfied,
        target_tokens: target,
    }
}

/// Non-secret, cache-affecting subset of [`WireStreamOptions`] forwarded from `engine@1` to
/// `context@1` so Cache-Safe prefix-reusing summarization aligns byte-for-byte with the live
/// conversation's provider KV-cache envelope (never carries `api_key`, raw HTTP `headers`, or
/// opaque `extra_body`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextWireProfile {
    /// Limit a controlled projection to one billable summary, so a second
    /// response can never mask missing usage from a failed first request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single_summary_request: bool,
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
    /// True when the active wire adapter omits prior-turn `Thinking` blocks before the latest
    /// non-synthetic user message (e.g. `ThinkingFormat::ReasoningContent` on DeepSeek/vLLM), so
    /// token estimation aligns with what the provider actually counts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_prior_turn_reasoning: bool,
}

impl ContextWireProfile {
    /// Project only the non-secret cache-affecting options from a live [`WireStreamOptions`].
    pub fn from_wire_options(opts: &WireStreamOptions) -> Self {
        Self {
            single_summary_request: false,
            reasoning_effort: opts.reasoning_effort,
            disable_reasoning: opts.disable_reasoning,
            temperature: opts.temperature,
            cache_retention: opts.cache_retention,
            cache_key: opts.cache_key.clone(),
            omit_prior_turn_reasoning: false,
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
    /// Optional pure Tier-0 overlay text to attach onto `<context_summary>` checkpoint messages
    /// when `compaction_level < 2` so budgeting, Cache-Safe Fork, and calibration stay unified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_overlay: Option<CheckpointOverlay>,
    /// True when a deferred turn-boundary compaction pass (iCode `BOUNDARY` mode) was booked at
    /// the previous turn boundary, instructing `context@1` to compact eligible older turns above
    /// `satisfied_tokens` while protecting the newest completed user turn verbatim.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub boundary_compaction: bool,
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
