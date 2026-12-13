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
    pub tool_call_id: String,
    pub tool_name: String,
    pub content: Vec<UserContent>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default = "now_ms")]
    pub timestamp: u64,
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

    pub fn tool_result_text(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        text: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Self::ToolResult(ToolResultMessage {
            tool_call_id: tool_call_id.into(),
            tool_name: tool_name.into(),
            content: vec![UserContent::text(text)],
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
}

impl ReasoningEffort {
    pub fn as_openai_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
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
        }
    }

    pub fn anthropic_budget_tokens(self) -> u32 {
        match self {
            Self::Minimal => 1_024,
            Self::Low => 2_048,
            Self::Medium => 8_192,
            Self::High => 16_384,
            Self::XHigh => 32_768,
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
            first_chunk: Duration::from_secs(60),
            idle: Duration::from_secs(60),
            total: Duration::from_secs(300),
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
            max_retries: 2,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(10),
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

/// Shared catalog metadata for well-known models so CLI, eval, and meta-loop stay consistent.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KnownModelSpec {
    pub id: &'static str,
    pub reasoning: bool,
    pub context_window: u32,
    pub max_tokens: u32,
    pub cost: ModelCost,
    pub supports_image_input: bool,
}

const KNOWN_MODELS: &[KnownModelSpec] = &[
    KnownModelSpec {
        id: "deepseek-flash",
        reasoning: true,
        context_window: 1_048_576,
        max_tokens: 16_384,
        cost: ModelCost {
            input: 0.27,
            output: 1.10,
            cache_read: 0.07,
            cache_write: 0.27,
        },
        supports_image_input: false,
    },
    KnownModelSpec {
        id: "deepseek-v4.1-flash",
        reasoning: true,
        context_window: 400_000,
        max_tokens: 16_384,
        cost: ModelCost {
            input: 0.27,
            output: 1.10,
            cache_read: 0.07,
            cache_write: 0.27,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "deepseek-v4-pro",
        reasoning: true,
        context_window: 1_048_576,
        max_tokens: 16_384,
        cost: ModelCost {
            input: 0.55,
            output: 2.19,
            cache_read: 0.14,
            cache_write: 0.55,
        },
        supports_image_input: false,
    },
    KnownModelSpec {
        id: "deepseek-chat",
        reasoning: false,
        context_window: 128_000,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 0.27,
            output: 1.10,
            cache_read: 0.07,
            cache_write: 0.27,
        },
        supports_image_input: false,
    },
    KnownModelSpec {
        id: "deepseek-reasoner",
        reasoning: true,
        context_window: 128_000,
        max_tokens: 16_384,
        cost: ModelCost {
            input: 0.55,
            output: 2.19,
            cache_read: 0.14,
            cache_write: 0.55,
        },
        supports_image_input: false,
    },
    KnownModelSpec {
        id: "gpt-4o",
        reasoning: false,
        context_window: 128_000,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 2.50,
            output: 10.00,
            cache_read: 1.25,
            cache_write: 0.0,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "gpt-4o-mini",
        reasoning: false,
        context_window: 128_000,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 0.15,
            output: 0.60,
            cache_read: 0.075,
            cache_write: 0.0,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "gpt-4.1",
        reasoning: false,
        context_window: 1_047_576,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 2.00,
            output: 8.00,
            cache_read: 0.50,
            cache_write: 0.0,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "o3-mini",
        reasoning: true,
        context_window: 200_000,
        max_tokens: 16_384,
        cost: ModelCost {
            input: 1.10,
            output: 4.40,
            cache_read: 0.55,
            cache_write: 0.0,
        },
        supports_image_input: false,
    },
    KnownModelSpec {
        id: "o4-mini",
        reasoning: true,
        context_window: 200_000,
        max_tokens: 16_384,
        cost: ModelCost {
            input: 1.10,
            output: 4.40,
            cache_read: 0.275,
            cache_write: 0.0,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "claude-sonnet-4-20250514",
        reasoning: true,
        context_window: 200_000,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 3.00,
            output: 15.00,
            cache_read: 0.30,
            cache_write: 3.75,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "claude-3-7-sonnet-20250219",
        reasoning: true,
        context_window: 200_000,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 3.00,
            output: 15.00,
            cache_read: 0.30,
            cache_write: 3.75,
        },
        supports_image_input: true,
    },
    KnownModelSpec {
        id: "claude-3-5-sonnet-20241022",
        reasoning: false,
        context_window: 200_000,
        max_tokens: 8_192,
        cost: ModelCost {
            input: 3.00,
            output: 15.00,
            cache_read: 0.30,
            cache_write: 3.75,
        },
        supports_image_input: true,
    },
];

/// Look up shared catalog metadata for a known model ID (case-insensitive).
pub fn lookup_known_model(model_id: &str) -> Option<KnownModelSpec> {
    let trimmed = model_id.trim();
    KNOWN_MODELS
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(trimmed))
        .copied()
}

/// Resolve default `max_tokens` for a model ID: uses catalog entry if known, otherwise `16_384`
/// for reasoning models and `8_192` for general models.
pub fn default_max_tokens_for_model(model_id: &str, reasoning: bool) -> u32 {
    if let Some(spec) = lookup_known_model(model_id) {
        return spec.max_tokens;
    }
    let lower = model_id.to_ascii_lowercase();
    if reasoning || lower.contains("reason") || lower.contains("flash") || lower.contains("pro") {
        16_384
    } else {
        8_192
    }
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
