pub use cordis_agent_ir::types::*;

use crate::executor::StreamLimits;
use crate::secret::SecretString;
use cordis::core::CancelToken;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

pub type PayloadHook = Arc<dyn Fn(&Model, &mut Value) + Send + Sync>;

#[derive(Clone, Default)]
pub struct StreamOptions {
    pub api_key: Option<SecretString>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<ReasoningEffort>,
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
    /// Optional fallback correlation_id used only when no active Cordis host scope
    /// (`current_correlation_id()`) is present. Precedence: host scope > options.correlation_id.
    pub correlation_id: Option<String>,
}

impl fmt::Debug for StreamOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamOptions")
            .field("api_key", &self.api_key)
            .field("temperature", &self.temperature)
            .field("max_tokens", &self.max_tokens)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("cache_retention", &self.cache_retention)
            .field("headers", &crate::transport::redact_headers(&self.headers))
            .field("extra_body", &self.extra_body)
            .field("timeouts", &self.timeouts)
            .field("retry", &self.retry)
            .field("limits", &self.limits)
            .field("cancel", &self.cancel.is_some())
            .field("on_payload", &self.on_payload.is_some())
            .field("correlation_id", &self.correlation_id)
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
            cache_retention: w.cache_retention,
            headers: w.headers,
            extra_body: w.extra_body,
            timeouts: w.timeouts,
            retry: w.retry,
            limits: None,
            cancel: None,
            on_payload: None,
            correlation_id: w.correlation_id,
        }
    }
}
