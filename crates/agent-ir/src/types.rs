use crate::redact::{redact_headers, redact_url};
use crate::secret::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Wire API family supported by the built-in adapters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Api {
    #[serde(rename = "openai-completions")]
    OpenAiCompletions,
    #[serde(rename = "openai-responses")]
    OpenAiResponses,
    #[serde(rename = "anthropic-messages")]
    AnthropicMessages,
    /// Extension point for user-registered custom wire protocols.
    #[serde(untagged)]
    Custom(String),
}

impl Api {
    pub fn as_str(&self) -> &str {
        match self {
            Self::OpenAiCompletions => "openai-completions",
            Self::OpenAiResponses => "openai-responses",
            Self::AnthropicMessages => "anthropic-messages",
            Self::Custom(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaxTokensField {
    #[default]
    MaxCompletionTokens,
    MaxTokens,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingFormat {
    /// Standard OpenAI `reasoning_effort` parameter.
    #[default]
    OpenAi,
    /// DeepSeek / vLLM style `reasoning_content` in response deltas.
    ReasoningContent,
}

/// Compatibility flags for third-party OpenAI-compatible endpoints
/// (DeepSeek, OpenRouter, vLLM, Ollama, relays, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenAiCompat {
    pub supports_store: bool,
    pub supports_developer_role: bool,
    pub supports_reasoning_effort: bool,
    pub supports_usage_in_streaming: bool,
    pub max_tokens_field: MaxTokensField,
    pub thinking_format: ThinkingFormat,
    /// Some proxies reject `strict` in tool definitions.
    pub supports_strict_tools: bool,
    /// Whether this OpenAI-compatible endpoint accepts `image_url` content parts.
    #[serde(default = "default_true")]
    pub supports_image_input: bool,
    /// Whether this OpenAI-compatible endpoint accepts an explicit `temperature` parameter
    /// (set `false` for fixed-temperature reasoning endpoints such as Moonshot Kimi K2.5/K3 or
    /// OpenAI reasoning models that reject `temperature != 1`).
    #[serde(default = "default_true")]
    pub supports_temperature: bool,
    /// Optional HTTP header name used to carry session/prompt-cache affinity keys on
    /// OpenAI-compatible gateways that support sticky routing (e.g. `"x-session-id"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id_header: Option<String>,
    /// Optional provider-specific body parameter name used to toggle reasoning/thinking on or off
    /// on OpenAI-compatible endpoints:
    /// - `"thinking"` emits a structured object `{ "type": "enabled" | "disabled" }` (Moonshot
    ///   Kimi, Zhipu GLM, Volcano Ark, etc.).
    /// - Any other name (e.g. `"enable_thinking"`) emits a boolean `true` / `false` (Qwen/vLLM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_enable_param: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for OpenAiCompat {
    fn default() -> Self {
        Self {
            supports_store: true,
            supports_developer_role: true,
            supports_reasoning_effort: true,
            supports_usage_in_streaming: true,
            max_tokens_field: MaxTokensField::MaxCompletionTokens,
            thinking_format: ThinkingFormat::OpenAi,
            supports_strict_tools: true,
            supports_image_input: true,
            supports_temperature: true,
            session_id_header: None,
            thinking_enable_param: None,
        }
    }
}

/// Per-million-token pricing (USD) for optional cost calculation.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelCost {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
    pub cache_write: f64,
}

/// Unified model descriptor (modeled after `pi-ai`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Model {
    /// Wire model ID sent to the provider (e.g. `gpt-4o`, `claude-sonnet-4-20250514`).
    pub id: String,
    /// Human-readable name (defaults to `id`).
    #[serde(default)]
    pub name: String,
    /// Wire protocol adapter to use.
    pub api: Api,
    /// Logical provider name (e.g. `openai`, `anthropic`, `deepseek`, `openrouter`).
    pub provider: String,
    /// Base URL (e.g. `https://api.openai.com/v1` or `https://api.anthropic.com`).
    pub base_url: String,
    #[serde(default)]
    pub reasoning: bool,
    #[serde(default = "default_context_window")]
    pub context_window: u32,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    #[serde(default)]
    pub cost: ModelCost,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub compat: Option<OpenAiCompat>,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Model")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("api", &self.api)
            .field("provider", &self.provider)
            .field("base_url", &redact_url(&self.base_url))
            .field("reasoning", &self.reasoning)
            .field("context_window", &self.context_window)
            .field("max_tokens", &self.max_tokens)
            .field("cost", &self.cost)
            .field("headers", &redact_headers(&self.headers))
            .field("compat", &self.compat)
            .finish()
    }
}

fn default_context_window() -> u32 {
    128_000
}

fn default_max_tokens() -> u32 {
    8_192
}

impl Model {
    pub fn openai_completions(id: impl Into<String>, base_url: impl Into<String>) -> Self {
        let id = id.into();
        Self {
            name: id.clone(),
            id,
            api: Api::OpenAiCompletions,
            provider: "openai".to_string(),
            base_url: base_url.into(),
            reasoning: false,
            context_window: default_context_window(),
            max_tokens: default_max_tokens(),
            cost: ModelCost::default(),
            headers: BTreeMap::new(),
            compat: None,
        }
    }

    pub fn openai_responses(id: impl Into<String>, base_url: impl Into<String>) -> Self {
        let id = id.into();
        Self {
            name: id.clone(),
            id,
            api: Api::OpenAiResponses,
            provider: "openai".to_string(),
            base_url: base_url.into(),
            reasoning: false,
            context_window: default_context_window(),
            max_tokens: default_max_tokens(),
            cost: ModelCost::default(),
            headers: BTreeMap::new(),
            compat: None,
        }
    }

    pub fn anthropic_messages(id: impl Into<String>, base_url: impl Into<String>) -> Self {
        let id = id.into();
        Self {
            name: id.clone(),
            id,
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            base_url: base_url.into(),
            reasoning: true,
            context_window: 200_000,
            max_tokens: 8_192,
            cost: ModelCost::default(),
            headers: BTreeMap::new(),
            compat: None,
        }
    }
}

/// Reference a model either by registered alias or by inline descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ModelRef {
    Alias(String),
    Inline(Box<Model>),
}

impl From<&str> for ModelRef {
    fn from(alias: &str) -> Self {
        Self::Alias(alias.to_string())
    }
}

impl From<String> for ModelRef {
    fn from(alias: String) -> Self {
        Self::Alias(alias)
    }
}

impl From<Model> for ModelRef {
    fn from(model: Model) -> Self {
        Self::Inline(Box::new(model))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageContent {
    /// Base64-encoded image bytes (without `data:...;base64,` prefix) or URL when `is_url = true`.
    pub data: String,
    pub mime_type: String,
    #[serde(default)]
    pub is_url: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UserContent {
    Text { text: String },
    Image(ImageContent),
}

impl UserContent {
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text { text: s.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
        /// Optional assistant message phase (e.g. OpenAI Responses `"commentary"` vs `"final_answer"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
        /// Optional provider output item id (e.g. OpenAI Responses `msg_...`) for lossless replay.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        /// True when this block came from a model refusal content part (e.g. OpenAI Responses `refusal`).
        #[serde(default, skip_serializing_if = "is_false")]
        is_refusal: bool,
    },
    Thinking {
        thinking: String,
        /// Opaque provider signature / encrypted content for lossless same-provider round-tripping.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// Optional provider item id (e.g. OpenAI Responses `rs_...`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        /// True when `thinking` originated from a provider-generated reasoning summary
        /// (e.g. OpenAI Responses `reasoning_summary_text`) rather than raw chain-of-thought
        /// (`reasoning_text`), preventing summary text from being replayed as raw reasoning.
        #[serde(default, skip_serializing_if = "is_false")]
        is_summary: bool,
    },
    /// Opaque redacted thinking block (e.g. Anthropic `redacted_thinking`).
    RedactedThinking { data: String },
    ToolCall {
        id: String,
        name: String,
        /// Parsed JSON arguments (empty object `{}` when model emits empty string for 0-arg tools,
        /// or `Value::Null` when malformed/incomplete).
        arguments: Value,
        /// Raw JSON string emitted by the model, preserved verbatim for debugging/self-correction.
        #[serde(default)]
        raw_arguments: String,
        /// Present if `raw_arguments` failed JSON parsing or was truncated.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parse_error: Option<String>,
        /// True when this tool call was started but never completed (e.g. `response.incomplete`
        /// or premature EOF). Incomplete tool calls are never executed or replayed as valid calls.
        #[serde(default, skip_serializing_if = "is_false")]
        incomplete: bool,
    },
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    #[default]
    Stop,
    Length,
    ToolUse,
    PauseTurn,
    Refusal,
    ContentFilter,
    Error,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageCost {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
    pub cache_write: f64,
    pub total: f64,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<UsageCost>,
}

impl Usage {
    /// Total prompt tokens reported by the upstream provider (`input + cache_read + cache_write`).
    pub fn prompt_tokens(&self) -> u64 {
        self.input
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_write)
    }

    pub fn compute_cost(&mut self, pricing: &ModelCost) {
        if self.total_tokens == 0 {
            self.total_tokens = self
                .input
                .saturating_add(self.output)
                .saturating_add(self.cache_read)
                .saturating_add(self.cache_write);
        }
        if !pricing.input.is_finite()
            || !pricing.output.is_finite()
            || !pricing.cache_read.is_finite()
            || !pricing.cache_write.is_finite()
            || pricing.input < 0.0
            || pricing.output < 0.0
            || pricing.cache_read < 0.0
            || pricing.cache_write < 0.0
        {
            self.cost = None;
            return;
        }
        if pricing.input == 0.0
            && pricing.output == 0.0
            && pricing.cache_read == 0.0
            && pricing.cache_write == 0.0
        {
            return;
        }
        let input = (self.input as f64 / 1_000_000.0) * pricing.input;
        let output = (self.output as f64 / 1_000_000.0) * pricing.output;
        let cache_read = (self.cache_read as f64 / 1_000_000.0) * pricing.cache_read;
        let cache_write = (self.cache_write as f64 / 1_000_000.0) * pricing.cache_write;
        let total = input + output + cache_read + cache_write;
        if !input.is_finite()
            || !output.is_finite()
            || !cache_read.is_finite()
            || !cache_write.is_finite()
            || !total.is_finite()
        {
            self.cost = None;
            return;
        }
        self.cost = Some(UsageCost {
            input,
            output,
            cache_read,
            cache_write,
            total,
        });
    }

    /// Accumulate another turn's `Usage` into `self` with saturating integer arithmetic
    /// and finite-only cost aggregation.
    pub fn saturating_add_assign(&mut self, other: &Usage) {
        self.input = self.input.saturating_add(other.input);
        self.output = self.output.saturating_add(other.output);
        self.cache_read = self.cache_read.saturating_add(other.cache_read);
        self.cache_write = self.cache_write.saturating_add(other.cache_write);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        if let Some(oc) = other.cost {
            if oc.input.is_finite()
                && oc.output.is_finite()
                && oc.cache_read.is_finite()
                && oc.cache_write.is_finite()
                && oc.total.is_finite()
            {
                let base = self.cost.unwrap_or_default();
                let next = UsageCost {
                    input: base.input + oc.input,
                    output: base.output + oc.output,
                    cache_read: base.cache_read + oc.cache_read,
                    cache_write: base.cache_write + oc.cache_write,
                    total: base.total + oc.total,
                };
                if next.input.is_finite()
                    && next.output.is_finite()
                    && next.cache_read.is_finite()
                    && next.cache_write.is_finite()
                    && next.total.is_finite()
                {
                    self.cost = Some(next);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssistantMessage {
    pub content: Vec<ContentBlock>,
    pub api: Api,
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub usage: Usage,
    #[serde(default)]
    pub stop_reason: StopReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    #[serde(default = "now_ms")]
    pub timestamp: u64,
}

impl AssistantMessage {
    pub fn empty_for(model: &Model) -> Self {
        Self {
            content: Vec::new(),
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: now_ms(),
        }
    }

    /// True if there are zero content blocks with actual data.
    pub fn is_completely_empty(&self) -> bool {
        self.content.iter().all(|block| match block {
            ContentBlock::Text { text, .. } => text.is_empty(),
            ContentBlock::Thinking {
                thinking,
                signature,
                ..
            } => thinking.is_empty() && signature.as_deref().unwrap_or("").is_empty(),
            ContentBlock::RedactedThinking { data } => data.is_empty(),
            ContentBlock::ToolCall { .. } => false,
        })
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        for block in &self.content {
            if let ContentBlock::Text { text, .. } = block {
                out.push_str(text);
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResultMessage {
    /// Compact control-plane observation preserved independently of the text budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<CheckObservation>,
    /// Optional structured error classification (e.g. `InvalidArguments`) preserved independently
    /// of untrusted output text for compaction detox and doom-loop governance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<crate::error::ToolErrorKind>,
    pub tool_call_id: String,
    pub tool_name: String,
    pub content: Vec<UserContent>,
    /// Trusted out-of-band context/guidance blocks injected alongside a tool result (e.g.
    /// directory-scoped project guidance pages). Stored separately from untrusted `content`
    /// so tool stdout/files can never spoof context receipts or bypass redaction/truncation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_blocks: Vec<String>,
    /// Typed control-plane receipt persisted when a governed `skill(action="load")` succeeds.
    /// Boxed to keep `ToolResultMessage` / `Message` compact for non-skill tool results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill: Option<Box<crate::skills::SkillLoadReceipt>>,
    /// Typed control-plane file-state receipts persisted when a trusted builtin fs tool
    /// (`read_file`, `edit_file`, `write_file`, `apply_patch`, `delete_file`) succeeds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_reads: Vec<crate::file_reads::FileReadReceipt>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default = "now_ms")]
    pub timestamp: u64,
}

impl ToolResultMessage {
    pub fn new(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        content: Vec<UserContent>,
        is_error: bool,
        timestamp: u64,
    ) -> Self {
        Self {
            check: None,
            error_kind: None,
            tool_call_id: tool_call_id.into(),
            tool_name: tool_name.into(),
            content,
            context_blocks: Vec::new(),
            skill: None,
            file_reads: Vec::new(),
            is_error,
            timestamp,
        }
    }

    pub fn with_context_blocks(mut self, blocks: Vec<String>) -> Self {
        self.context_blocks = blocks;
        self
    }

    pub fn with_error_kind(mut self, kind: crate::error::ToolErrorKind) -> Self {
        self.error_kind = Some(kind);
        self
    }

    /// Returns `true` when this error result represents a schema/argument validation failure
    /// (Tier-0 SSOT shared by Tier-1 `context@1` and Tier-2 `engine@1`).
    pub fn is_invalid_arguments_error(&self) -> bool {
        if !self.is_error {
            return false;
        }
        if self.error_kind == Some(crate::error::ToolErrorKind::InvalidArguments) {
            return true;
        }
        self.content
            .iter()
            .find_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                UserContent::Image(_) => None,
            })
            .is_some_and(crate::error::is_invalid_arguments_text_head)
    }

    pub fn has_context_blocks(&self) -> bool {
        !self.context_blocks.is_empty()
    }

    /// Iterate over all text payloads (`content` text blocks followed by typed `context_blocks`).
    pub fn all_text_blocks(&self) -> impl Iterator<Item = &str> {
        self.content
            .iter()
            .filter_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                UserContent::Image(_) => None,
            })
            .chain(self.context_blocks.iter().map(String::as_str))
    }

    /// Total UTF-8 byte count across `content` text blocks and typed `context_blocks`.
    pub fn total_text_bytes(&self) -> usize {
        self.all_text_blocks()
            .map(str::len)
            .fold(0usize, usize::saturating_add)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Message {
    User {
        content: Vec<UserContent>,
        #[serde(default = "now_ms")]
        timestamp: u64,
        /// `true` when this user-role message was injected synthetically by the engine
        /// (e.g. `<context_summary>`, `<tool_call_truncated>`, `<turn_aborted>`), allowing
        /// adapters such as DeepSeek `reasoning_content` to distinguish control markers from real
        /// human turns without breaking backward JSON wire compatibility.
        #[serde(default, skip_serializing_if = "is_false")]
        synthetic: bool,
    },
    Assistant(AssistantMessage),
    ToolResult(ToolResultMessage),
}

impl Message {
    pub fn user_text(text: impl Into<String>) -> Self {
        Self::User {
            content: vec![UserContent::text(text)],
            timestamp: now_ms(),
            synthetic: false,
        }
    }

    pub fn user_content(content: Vec<UserContent>, timestamp: u64) -> Self {
        Self::User {
            content,
            timestamp,
            synthetic: false,
        }
    }

    pub fn synthetic_user_text(text: impl Into<String>, timestamp: u64) -> Self {
        Self::User {
            content: vec![UserContent::text(text)],
            timestamp,
            synthetic: true,
        }
    }

    /// Canonical zero-payload tombstone for messages retired behind `CompactionCheckpoint::covered_until`.
    pub fn compacted_tombstone() -> Self {
        Self::User {
            content: Vec::new(),
            timestamp: 0,
            synthetic: true,
        }
    }

    /// Returns `true` when this message is a canonical [`Self::compacted_tombstone`].
    pub fn is_compacted_tombstone(&self) -> bool {
        matches!(
            self,
            Self::User { content, timestamp: 0, synthetic: true } if content.is_empty()
        )
    }

    pub fn tool_result_text(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        text: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Self::ToolResult(ToolResultMessage {
            check: None,
            error_kind: None,
            tool_call_id: tool_call_id.into(),
            tool_name: tool_name.into(),
            content: vec![UserContent::text(text)],
            context_blocks: Vec::new(),
            skill: None,
            file_reads: Vec::new(),
            is_error,
            timestamp: now_ms(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolChoice {
    Auto,
    None,
    Required,
    Tool { name: String },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Context {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheRetention {
    None,
    #[default]
    Short,
    Long,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    Minimal,
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl ReasoningEffort {
    pub fn as_openai_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }

    /// Map unified reasoning effort to Anthropic adaptive thinking `output_config.effort`.
    /// Preserves native `xhigh` on models that support it (Claude 4.7+ / 5+), and falls back
    /// to `high` on earlier adaptive models (e.g. 4.6) without silently escalating cost to `max`.
    pub fn as_anthropic_effort(self, supports_xhigh: bool) -> &'static str {
        match self {
            Self::Minimal | Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => {
                if supports_xhigh {
                    "xhigh"
                } else {
                    "high"
                }
            }
            Self::Max => "max",
        }
    }

    pub fn anthropic_budget_tokens(self) -> u32 {
        match self {
            Self::Minimal => 1_024,
            Self::Low => 2_048,
            Self::Medium => 8_192,
            Self::High => 16_384,
            Self::XHigh => 32_768,
            Self::Max => 65_536,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimeoutConfig {
    /// Max wait from sending HTTP request until headers / first SSE chunk arrives.
    pub first_chunk: Duration,
    /// Max gap between consecutive SSE chunks (comment heartbeats reset this timer).
    pub idle: Duration,
    /// Max total wall-clock duration for a single attempt.
    pub total: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            first_chunk: Duration::from_secs(120),
            idle: Duration::from_secs(120),
            total: Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetryConfig {
    /// Max retries *before* any content block has been emitted to the consumer.
    pub max_retries: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    /// Whether `EmptyResponse` (PrematureEof / NoContent) triggers pre-first-chunk retry.
    pub retry_on_empty_response: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 4,
            initial_backoff: Duration::from_millis(1_000),
            max_backoff: Duration::from_millis(30_000),
            retry_on_empty_response: true,
        }
    }
}

/// Serializable subset of `StreamOptions` accepted over the JSON / `ExternService` face.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WireStreamOptions {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_wire_opt"
    )]
    pub api_key: Option<SecretString>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<ReasoningEffort>,
    /// Explicitly suppress reasoning/thinking parameters on the wire even when `model.reasoning`
    /// is `true` (used by compaction summarization and `StripReasoning` recovery).
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_reasoning: bool,
    pub cache_retention: CacheRetention,
    pub headers: BTreeMap<String, String>,
    pub extra_body: BTreeMap<String, Value>,
    pub timeouts: Option<TimeoutConfig>,
    pub retry: Option<RetryConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Optional prefix-cache routing key (e.g. session ID) forwarded as `prompt_cache_key` /
    /// `session_id` / `x-session-id` where supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
}

impl fmt::Debug for WireStreamOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireStreamOptions")
            .field("api_key", &self.api_key)
            .field("temperature", &self.temperature)
            .field("max_tokens", &self.max_tokens)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("disable_reasoning", &self.disable_reasoning)
            .field("cache_retention", &self.cache_retention)
            .field("headers", &redact_headers(&self.headers))
            .field("extra_body", &self.extra_body)
            .field("timeouts", &self.timeouts)
            .field("retry", &self.retry)
            .field("correlation_id", &self.correlation_id)
            .field("cache_key", &self.cache_key)
            .finish()
    }
}

/// Unified streaming event emitted by all protocol adapters (modeled after `pi-ai`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AssistantMessageEvent {
    Start {
        partial: AssistantMessage,
    },
    TextStart {
        content_index: usize,
    },
    TextDelta {
        content_index: usize,
        delta: String,
    },
    TextEnd {
        content_index: usize,
        content: String,
    },
    ThinkingStart {
        content_index: usize,
    },
    ThinkingDelta {
        content_index: usize,
        delta: String,
    },
    ThinkingEnd {
        content_index: usize,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    ToolCallStart {
        content_index: usize,
        id: String,
        name: String,
    },
    ToolCallDelta {
        content_index: usize,
        delta: String,
        /// Best-effort partial JSON snapshot parsed so far.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial_arguments: Option<Value>,
    },
    ToolCallEnd {
        content_index: usize,
        id: String,
        name: String,
        arguments: Value,
        raw_arguments: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parse_error: Option<String>,
    },
    Done {
        reason: StopReason,
        message: AssistantMessage,
    },
    Error {
        reason: StopReason,
        error: crate::error::ProviderErrorKind,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
        partial: AssistantMessage,
    },
}

impl AssistantMessageEvent {
    /// True if this event delivers substantive model output (`TextDelta`, `ThinkingDelta`,
    /// `ToolCallStart`, or `ToolCallDelta`) rather than an empty block-open/close placeholder.
    ///
    /// Shared by `executor` and `stream` so retry-eligibility and placeholder buffering never drift.
    pub fn is_substantive(&self) -> bool {
        matches!(
            self,
            Self::TextDelta { .. }
                | Self::ThinkingDelta { .. }
                | Self::ToolCallStart { .. }
                | Self::ToolCallDelta { .. }
        )
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Redacted model summary returned by `provider@1::list_models`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireModelSummary {
    pub alias: String,
    pub id: String,
    pub name: String,
    pub api: Api,
    pub provider: String,
    pub base_url: String,
    pub reasoning: bool,
    pub context_window: u32,
    pub max_tokens: u32,
    pub cost: ModelCost,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat: Option<OpenAiCompat>,
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_encoded_byte_len(val: &Value) -> usize {
    let mut counter = CountingWriter(0);
    let _ = serde_json::to_writer(&mut counter, val);
    counter.0
}

fn user_content_byte_size(items: &[UserContent]) -> usize {
    items.iter().fold(0usize, |acc, item| {
        let len = match item {
            UserContent::Text { text } => text.len(),
            UserContent::Image(img) => img.data.len(),
        };
        acc.saturating_add(len)
    })
}

/// Count total payload bytes carried by a single [`Message`] across ALL text/media carriers:
/// - `User`: text blocks + image payload bytes;
/// - `Assistant`: text + thinking + thinking signature + redacted thinking + `ToolCall` name &
///   arguments (`raw_arguments` when present, otherwise compact JSON-encoded `arguments`);
/// - `ToolResult`: `tool_name` + `content` (text/images) + typed `context_blocks`.
pub fn message_content_byte_size(msg: &Message) -> usize {
    match msg {
        Message::User { content, .. } => user_content_byte_size(content),
        Message::Assistant(asst) => asst.content.iter().fold(0usize, |acc, block| {
            let len = match block {
                ContentBlock::Text { text, .. } => text.len(),
                ContentBlock::Thinking {
                    thinking,
                    signature,
                    ..
                } => thinking
                    .len()
                    .saturating_add(signature.as_deref().map_or(0, str::len)),
                ContentBlock::RedactedThinking { data } => data.len(),
                ContentBlock::ToolCall {
                    name,
                    raw_arguments,
                    arguments,
                    ..
                } => {
                    let args_len = if !raw_arguments.is_empty() {
                        raw_arguments.len()
                    } else {
                        json_encoded_byte_len(arguments)
                    };
                    name.len().saturating_add(args_len)
                }
            };
            acc.saturating_add(len)
        }),
        Message::ToolResult(tr) => {
            let ctx_bytes = tr
                .context_blocks
                .iter()
                .map(String::len)
                .fold(0usize, usize::saturating_add);
            tr.tool_name
                .len()
                .saturating_add(user_content_byte_size(&tr.content))
                .saturating_add(ctx_bytes)
        }
    }
}

/// Count total payload bytes across a slice of [`Message`]s using [`message_content_byte_size`]
/// with saturating arithmetic.
pub fn messages_content_byte_size(msgs: &[Message]) -> usize {
    msgs.iter()
        .map(message_content_byte_size)
        .fold(0usize, usize::saturating_add)
}

/// A tool's observation of a particular check. It cannot certify task completion.
/// Kept out of textual content so replay, clipping and provider formatting cannot
/// turn arbitrary stdout into a control signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckObservation {
    /// A complete, directly observed invocation reported tests with exit zero.
    Reported,
    /// A direct report with other checks still unsettled.
    Partial,
    Failed,
    Empty,
    Incomplete,
    Pending,
    Baseline,
    /// Opaque execution, including commands with unknown side effects.
    Unverified,
}
