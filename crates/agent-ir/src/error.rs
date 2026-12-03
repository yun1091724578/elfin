use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyResponseReason {
    /// Stream or HTTP response ended (EOF) without any content and without a valid terminal event.
    PrematureEof,
    /// Protocol emitted a terminal event (e.g. `[DONE]` / `message_stop`), but produced zero content blocks.
    NoContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutPhase {
    FirstChunk,
    Idle,
    Total,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProviderErrorKind {
    Auth,
    RateLimited,
    ContextLengthExceeded,
    BadRequest,
    Upstream { status: Option<u16> },
    Network,
    Timeout { phase: TimeoutPhase },
    Cancelled,
    EmptyResponse { reason: EmptyResponseReason },
    Protocol,
    Config,
    ModelNotFound,
}

#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct ProviderError {
    pub kind: ProviderErrorKind,
    pub message: String,
    pub status: Option<u16>,
    pub retry_after: Option<Duration>,
    pub provider_code: Option<String>,
}

impl ProviderError {
    pub fn new(kind: ProviderErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            status: None,
            retry_after: None,
            provider_code: None,
        }
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    pub fn with_retry_after(mut self, retry_after: Option<Duration>) -> Self {
        self.retry_after = retry_after;
        self
    }

    pub fn with_provider_code(mut self, code: Option<String>) -> Self {
        self.provider_code = code;
        self
    }

    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self::new(ProviderErrorKind::Cancelled, msg)
    }

    pub fn timeout(phase: TimeoutPhase, msg: impl Into<String>) -> Self {
        Self::new(ProviderErrorKind::Timeout { phase }, msg)
    }

    pub fn empty_response(reason: EmptyResponseReason, msg: impl Into<String>) -> Self {
        Self::new(ProviderErrorKind::EmptyResponse { reason }, msg)
    }

    /// Serialize this error as structured JSON so legacy T2 string callers can
    /// recover the exact `ProviderErrorKind`, HTTP status, and `retry_after_ms`.
    pub fn to_wire_json(&self) -> String {
        serde_json::json!({
            "error": self.kind,
            "message": self.message,
            "status": self.status,
            "provider_code": self.provider_code,
            "retry_after_ms": self
                .retry_after
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        })
        .to_string()
    }

    /// Whether this error is eligible for automatic retry *before* any content
    /// has been emitted to the stream consumer.
    pub fn is_retryable_before_first_chunk(&self, retry_on_empty_response: bool) -> bool {
        match self.kind {
            ProviderErrorKind::RateLimited | ProviderErrorKind::Network => true,
            ProviderErrorKind::Upstream { status } => matches!(
                status.or(self.status),
                Some(408 | 429 | 500 | 502 | 503 | 504 | 529) | None
            ),
            ProviderErrorKind::Timeout {
                phase: TimeoutPhase::FirstChunk,
            } => true,
            ProviderErrorKind::EmptyResponse { .. } => retry_on_empty_response,
            ProviderErrorKind::Auth
            | ProviderErrorKind::ContextLengthExceeded
            | ProviderErrorKind::BadRequest
            | ProviderErrorKind::Timeout { .. }
            | ProviderErrorKind::Cancelled
            | ProviderErrorKind::Protocol
            | ProviderErrorKind::Config
            | ProviderErrorKind::ModelNotFound => false,
        }
    }

    /// Classify an HTTP error status and body from OpenAI/Anthropic/compatible APIs.
    pub fn from_http_status(status: u16, body: &str, retry_after: Option<Duration>) -> Self {
        let parsed = serde_json::from_str::<serde_json::Value>(body).ok();
        let (code, err_type, extracted_msg, embedded_status) =
            extract_error_fields(parsed.as_ref());
        let provider_code = code.clone().or_else(|| err_type.clone());
        let effective_status = if (200..300).contains(&status) {
            embedded_status.unwrap_or(status)
        } else {
            status
        };
        let msg = extracted_msg.unwrap_or_else(|| {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                format!("HTTP {effective_status} with empty error body")
            } else {
                format!(
                    "HTTP {effective_status}: {}",
                    truncate_for_error(trimmed, 512)
                )
            }
        });

        let lower = msg.to_ascii_lowercase();
        let code_lower = format!(
            "{} {}",
            code.as_deref().unwrap_or(""),
            err_type.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();

        let kind = if effective_status == 401
            || effective_status == 403
            || code_lower.contains("invalid_api_key")
            || code_lower.contains("authentication")
            || code_lower.contains("permission_error")
            || ((200..300).contains(&effective_status)
                && (code_lower.contains("auth") || code_lower.contains("permission")))
        {
            ProviderErrorKind::Auth
        } else if effective_status == 429
            || code_lower.contains("rate_limit")
            || code_lower.contains("too_many_requests")
            || ((200..300).contains(&effective_status) && lower.contains("rate limit"))
        {
            ProviderErrorKind::RateLimited
        } else if is_context_length_error(&lower, &code_lower) {
            ProviderErrorKind::ContextLengthExceeded
        } else if (400..500).contains(&effective_status) && effective_status != 408 {
            ProviderErrorKind::BadRequest
        } else {
            ProviderErrorKind::Upstream {
                status: Some(effective_status),
            }
        };

        Self::new(kind, msg)
            .with_status(effective_status)
            .with_retry_after(retry_after)
            .with_provider_code(provider_code)
    }

    /// Classify an in-band SSE JSON error object (e.g. Chat Completions `{"error": {...}}`
    /// or Responses `response.failed`) using the same error-code taxonomy as HTTP errors.
    /// Does not fabricate an HTTP `status` unless the error object explicitly carries one.
    pub fn from_sse_error_object(err_obj: &serde_json::Value, fallback_msg: &str) -> Self {
        let (code, err_type, extracted_msg, embedded_status) = extract_error_fields(Some(err_obj));
        let provider_code = code.clone().or_else(|| err_type.clone());
        let msg = extracted_msg.unwrap_or_else(|| fallback_msg.to_string());
        let lower = msg.to_ascii_lowercase();
        let code_lower = format!(
            "{} {}",
            code.as_deref().unwrap_or(""),
            err_type.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();

        let kind = if matches!(embedded_status, Some(401 | 403))
            || code_lower.contains("auth")
            || code_lower.contains("invalid_api_key")
            || code_lower.contains("permission")
        {
            ProviderErrorKind::Auth
        } else if embedded_status == Some(429)
            || code_lower.contains("rate_limit")
            || code_lower.contains("too_many_requests")
            || lower.contains("rate limit")
        {
            ProviderErrorKind::RateLimited
        } else if is_context_length_error(&lower, &code_lower) {
            ProviderErrorKind::ContextLengthExceeded
        } else if embedded_status.is_some_and(|st| (400..500).contains(&st) && st != 408)
            || code_lower.contains("invalid_request")
            || code_lower.contains("bad_request")
            || code_lower.contains("not_found")
            || code_lower.contains("request_too_large")
        {
            ProviderErrorKind::BadRequest
        } else if code_lower.contains("overloaded") {
            ProviderErrorKind::Upstream {
                status: embedded_status.or(Some(529)),
            }
        } else {
            ProviderErrorKind::Upstream {
                status: embedded_status,
            }
        };

        let mut err = Self::new(kind, msg).with_provider_code(provider_code);
        if let Some(st) = embedded_status {
            err = err.with_status(st);
        }
        err
    }
}

fn extract_error_fields(
    value: Option<&serde_json::Value>,
) -> (Option<String>, Option<String>, Option<String>, Option<u16>) {
    let Some(v) = value else {
        return (None, None, None, None);
    };
    let err = v.get("error").unwrap_or(v);
    let extract_str_or_u64 = |field: Option<&serde_json::Value>| -> Option<String> {
        field.and_then(|c| {
            c.as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| c.as_u64().map(|n| n.to_string()))
        })
    };
    let code = extract_str_or_u64(err.get("code"));
    let err_type = extract_str_or_u64(err.get("type"));
    let embedded_status = [
        err.get("status"),
        err.get("status_code"),
        err.get("code"),
        v.get("status"),
    ]
    .into_iter()
    .flatten()
    .find_map(|s| {
        s.as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| s.as_str().and_then(|st| st.parse::<u16>().ok()))
            .filter(|&st| (400..=599).contains(&st))
    });
    let message = err
        .get("message")
        .and_then(|m| m.as_str())
        .map(|m| truncate_for_error(m, 1024).to_string());
    (code, err_type, message, embedded_status)
}

fn is_context_length_error(msg_lower: &str, code_lower: &str) -> bool {
    code_lower.contains("context_length")
        || msg_lower.contains("context length")
        || msg_lower.contains("maximum context")
        || msg_lower.contains("prompt is too long")
        || msg_lower.contains("too many tokens")
        || msg_lower.contains("exceeds the context window")
}

fn truncate_for_error(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub type Result<T> = std::result::Result<T, ProviderError>;
