pub use elfin_ir::types::*;

use crate::secret::SecretString;
use corin::core::CancelToken;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

pub const DEFAULT_MAX_CONTENT_BLOCKS: usize = 1024;

/// Unified memory and framing limits enforced fail-closed (`ProviderErrorKind::Protocol`)
/// across SSE parsing, pre-`Start` event buffering, and cumulative decoded message size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamLimits {
    pub max_sse_line_bytes: usize,
    pub max_sse_event_bytes: usize,
    pub max_sse_meta_bytes: usize,
    pub max_pending_events: usize,
    pub max_pending_bytes: usize,
    pub max_total_message_bytes: usize,
    pub max_content_blocks: usize,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_sse_line_bytes: crate::sse::MAX_SSE_LINE_BYTES,
            max_sse_event_bytes: crate::sse::MAX_SSE_EVENT_BYTES,
            max_sse_meta_bytes: crate::sse::MAX_SSE_META_BYTES,
            max_pending_events: 64,
            max_pending_bytes: 2 * 1024 * 1024,
            max_total_message_bytes: 32 * 1024 * 1024,
            max_content_blocks: DEFAULT_MAX_CONTENT_BLOCKS,
        }
    }
}

pub type PayloadHook = Arc<dyn Fn(&Model, &mut Value) + Send + Sync>;

#[derive(Clone, Default)]
pub struct StreamOptions {
    pub api_key: Option<SecretString>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<ReasoningEffort>,
    /// Explicitly suppress reasoning/thinking parameters and replayed reasoning blocks on the wire
    /// even when `model.reasoning` is `true` (used by compaction summarization and `StripReasoning`).
    pub disable_reasoning: bool,
    /// Optional provider-specific body parameter name (e.g. `"enable_thinking"`) resolved from
    /// model compat override or catalog spec to toggle reasoning on/off on OpenAI-compatible relays.
    pub thinking_enable_param: Option<String>,
    pub cache_retention: CacheRetention,
    pub headers: BTreeMap<String, String>,
    pub extra_body: BTreeMap<String, Value>,
    pub timeouts: Option<TimeoutConfig>,
    pub retry: Option<RetryConfig>,
    /// Optional per-request streaming memory/framing limits override (T1 only; not exposed on
    /// `WireStreamOptions` so untrusted JSON callers cannot raise host memory caps).
    pub limits: Option<StreamLimits>,
    pub cancel: Option<CancelToken>,
    pub on_payload: Option<PayloadHook>,
    /// Optional fallback correlation_id used only when no active Corin host scope
    /// (`current_correlation_id()`) is present. Precedence: host scope > options.correlation_id.
    pub correlation_id: Option<String>,
    /// Optional prefix-cache routing key (e.g. session ID) forwarded as `prompt_cache_key` /
    /// `session_id` / `x-session-id` where supported.
    pub cache_key: Option<String>,
}

impl fmt::Debug for StreamOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamOptions")
            .field("api_key", &self.api_key)
            .field("temperature", &self.temperature)
            .field("max_tokens", &self.max_tokens)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("disable_reasoning", &self.disable_reasoning)
            .field("thinking_enable_param", &self.thinking_enable_param)
            .field("cache_retention", &self.cache_retention)
            .field("headers", &elfin_ir::redact_headers(&self.headers))
            .field("extra_body", &self.extra_body)
            .field("timeouts", &self.timeouts)
            .field("retry", &self.retry)
            .field("limits", &self.limits)
            .field("cancel", &self.cancel.is_some())
            .field("on_payload", &self.on_payload.is_some())
            .field("correlation_id", &self.correlation_id)
            .field("cache_key", &self.cache_key)
            .finish()
    }
}

impl From<WireStreamOptions> for StreamOptions {
    fn from(w: WireStreamOptions) -> Self {
        Self {
            api_key: w.api_key,
            temperature: w.temperature,
            max_tokens: w.max_tokens,
            reasoning_effort: w.reasoning_effort,
            disable_reasoning: w.disable_reasoning,
            thinking_enable_param: None,
            cache_retention: w.cache_retention,
            headers: w.headers,
            extra_body: w.extra_body,
            timeouts: w.timeouts,
            retry: w.retry,
            limits: None,
            cancel: None,
            on_payload: None,
            correlation_id: w.correlation_id,
            cache_key: w.cache_key,
        }
    }
}
