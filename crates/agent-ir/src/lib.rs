//! Tier-0 pure contract crate for `cordis-agent`.
//!
//! Holds provider-agnostic IR types (`Model`, `Message`, `ContentBlock`, `AssistantMessage`,
//! `AssistantMessageEvent`, `Context`, `ToolDefinition`), error taxonomy (`ProviderError`,
//! `ProviderErrorKind`), and credential-redaction primitives (`SecretString`, `redact_url`,
//! `redact_headers`).
//!
//! Strictly zero async runtime (`tokio`), zero HTTP (`reqwest`), and zero `rust-cordis-*`
//! dependencies — enforced by `cargo xtask arch`.

pub mod engine;
pub mod error;
pub mod redact;
pub mod secret;
pub mod types;

pub use engine::{
    AgentEvent, BudgetExceededReason, CancelOutcome, CancelRequest, EngineError, EngineErrorKind,
    EngineResult, ProviderCallRequest, RunRequest, RunResult, RunStatus, SessionRequest,
    SessionSnapshot, SteerOutcome, SteerRequest, ToolExecutionOutput, ToolExecutionRequest,
    ToolSpec, TurnBudget, MAX_SAFE_TIMEOUT_MS,
};
pub use error::{EmptyResponseReason, ProviderError, ProviderErrorKind, Result, TimeoutPhase};
pub use redact::{redact_headers, redact_url};
pub use secret::{serialize_wire_opt, SecretString};
pub use types::{
    now_ms, Api, AssistantMessage, AssistantMessageEvent, CacheRetention, ContentBlock, Context,
    ImageContent, MaxTokensField, Message, Model, ModelCost, ModelRef, OpenAiCompat,
    ReasoningEffort, RetryConfig, StopReason, ThinkingFormat, TimeoutConfig, ToolChoice,
    ToolDefinition, ToolResultMessage, Usage, UsageCost, UserContent, WireStreamOptions,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn tier0_ir_redaction_and_error_classification_work_without_runtime() {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer sk-secret".to_string());
        headers.insert("Content-Type".to_string(), "application/json".to_string());
        let redacted = redact_headers(&headers);
        assert_eq!(
            redacted.get("Authorization").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            redacted.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            redact_url("https://user:pass@example.com/v1?key=abc#frag"),
            "https://[REDACTED]@example.com/v1?[REDACTED]"
        );
        for sneaky in [
            "http:user:secret@example.com/v1",
            "https:/user:secret@example.com/v1",
            "http:\\\\user:secret@example.com/v1",
            "https://user:secret@example.com\\v1",
            "\u{00A0}https://user:secret@example.com/v1",
            "\u{3000}https://user:secret@example.com/v1\u{00A0}",
            "\u{2003}http://user:secret@example.com/v1",
            "\u{FEFF}https://user:secret@example.com/v1",
            "\u{0085}https://user:secret@example.com/v1",
        ] {
            let out = redact_url(sneaky);
            assert!(
                !out.contains("secret"),
                "password leaked in `{out}` for `{sneaky:?}`"
            );
            assert!(
                out.contains("[REDACTED]@example.com"),
                "expected redaction in `{out}` for `{sneaky:?}`"
            );
        }
        assert_eq!(
            redact_url("https://api.openai.com/v1/models@latest"),
            "https://api.openai.com/v1/models@latest"
        );

        let mut huge_usage = Usage {
            input: u64::MAX,
            output: 10,
            cache_read: 5,
            cache_write: 5,
            total_tokens: 0,
            cost: None,
        };
        huge_usage.compute_cost(&ModelCost::default());
        assert_eq!(huge_usage.total_tokens, u64::MAX);

        let err =
            ProviderError::from_http_status(429, r#"{"error":{"message":"slow down"}}"#, None);
        assert_eq!(err.kind, ProviderErrorKind::RateLimited);
        assert!(err.is_retryable_before_first_chunk(false));
    }
}
