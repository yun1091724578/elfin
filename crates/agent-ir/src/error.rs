use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

/// Structured tool-error classification preserved on [`crate::types::ToolResultMessage`]
/// independently of untrusted output text so Tier-1 (`context@1`) and Tier-2 (`engine@1`) never
/// guess error categories by scanning command/test stdout.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolErrorKind {
    /// Tool arguments failed JSON parsing, duplicate-key checking, or schema/shape validation.
    InvalidArguments,
    /// The Engine cannot prove that the tool's side effects completed or stopped.
    OutcomeUnknown,
}

/// Strict line-0 prefix fallback for legacy persisted transcripts or third-party/MCP tools that
/// did not attach [`crate::ToolResultDetails::InvalidArguments`]. Never performs unanchored
/// substring scans over command/test stdout and never hardcodes Tier-1 builtin tool names.
pub(crate) fn is_invalid_arguments_text_head(first_text: &str) -> bool {
    let trimmed = first_text.trim_start();
    let head_end = trimmed.floor_char_boundary(trimmed.len().min(256));
    let head = trimmed[..head_end].to_ascii_lowercase();
    head.starts_with("invalid json arguments")
        || head.starts_with("duplicate json key")
        || head.starts_with("missing required field `")
        || head.starts_with("unknown field `")
        || head.starts_with("cannot combine `")
        || (head.starts_with("invalid ") && head.contains(" arguments:"))
        || (head.starts_with("invalid `") && head.contains("` arguments:"))
        || starts_with_tool_requires_field(&head)
}

fn starts_with_tool_requires_field(head: &str) -> bool {
    let Some((tool, rest)) = head.split_once(" requires `") else {
        return false;
    };
    !tool.is_empty()
        && tool
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && rest.contains('`')
}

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

impl ProviderErrorKind {
    /// Whether this error kind represents a transient transport or upstream failure eligible for
    /// bounded automatic retry (shared Tier-0 SSOT across `provider@1` pre-content retry and
    /// `engine@1` mid-stream uncommitted turn withdrawal & retry).
    pub fn is_transient_transport_or_upstream(&self, status: Option<u16>) -> bool {
        match *self {
            Self::RateLimited | Self::Network => true,
            Self::Upstream {
                status: kind_status,
            } => matches!(
                kind_status.or(status),
                Some(403 | 408 | 429 | 500 | 502 | 503 | 504 | 520..=526 | 529) | None
            ),
            Self::Timeout {
                phase: TimeoutPhase::FirstChunk | TimeoutPhase::Idle,
            } => true,
            Self::Auth
            | Self::ContextLengthExceeded
            | Self::BadRequest
            | Self::Timeout { .. }
            | Self::Cancelled
            | Self::EmptyResponse { .. }
            | Self::Protocol
            | Self::Config
            | Self::ModelNotFound => false,
        }
    }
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
        if self.kind.is_transient_transport_or_upstream(self.status) {
            return true;
        }
        matches!(self.kind, ProviderErrorKind::EmptyResponse { .. }) && retry_on_empty_response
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
        let raw_msg = extracted_msg.unwrap_or_else(|| {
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
        let msg = crate::redact::redact_secrets_in_text(&raw_msg);

        let lower = msg.to_ascii_lowercase();
        let code_lower = format!(
            "{} {}",
            code.as_deref().unwrap_or(""),
            err_type.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();

        let kind = if is_quota_exhausted_error(&lower, &code_lower) {
            ProviderErrorKind::BadRequest
        } else if is_gateway_wrapped_upstream_403(Some(effective_status), &lower, &code_lower) {
            ProviderErrorKind::Upstream {
                status: Some(effective_status),
            }
        } else if effective_status == 401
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
        } else if effective_status == 413 || is_context_length_error(&lower, &code_lower) {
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
        let raw_msg = extracted_msg.unwrap_or_else(|| fallback_msg.to_string());
        let msg = crate::redact::redact_secrets_in_text(&raw_msg);
        let lower = msg.to_ascii_lowercase();
        let code_lower = format!(
            "{} {}",
            code.as_deref().unwrap_or(""),
            err_type.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();

        let kind = if is_quota_exhausted_error(&lower, &code_lower) {
            ProviderErrorKind::BadRequest
        } else if is_gateway_wrapped_upstream_403(embedded_status, &lower, &code_lower) {
            ProviderErrorKind::Upstream {
                status: embedded_status,
            }
        } else if matches!(embedded_status, Some(401 | 403))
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
        } else if embedded_status == Some(413) || is_context_length_error(&lower, &code_lower) {
            ProviderErrorKind::ContextLengthExceeded
        } else if embedded_status.is_some_and(|st| (400..500).contains(&st) && st != 408)
            || code_lower.contains("invalid_request")
            || code_lower.contains("bad_request")
            || code_lower.contains("not_found")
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

    /// True when an upstream endpoint rejected `stream_options` / `include_usage` as an
    /// unsupported parameter (eligible for one-shot protocol capability downgrade).
    pub fn is_stream_options_rejected(&self) -> bool {
        if !matches!(self.kind, ProviderErrorKind::BadRequest) && self.status != Some(400) {
            return false;
        }
        let lower_msg = self.message.to_ascii_lowercase();
        let lower_code = self
            .provider_code
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        lower_msg.contains("stream_options")
            || lower_msg.contains("include_usage")
            || lower_code.contains("stream_options")
    }

    /// True when this error indicates the upstream rejected an attached image input.
    pub fn is_image_input_rejected(&self) -> bool {
        is_image_input_rejected_fields(self.status, self.provider_code.as_deref(), &self.message)
    }

    /// True when this error indicates the upstream rejected replayed encrypted/signed reasoning
    /// or thinking history items (e.g. after cross-model switching).
    pub fn is_reasoning_replay_rejected(&self) -> bool {
        is_reasoning_replay_rejected_fields(
            self.status,
            self.provider_code.as_deref(),
            &self.message,
        )
    }
}

/// SSOT classifier for image-input rejection errors across `elfin-provider` and `elfin-engine`.
pub fn is_image_input_rejected_fields(
    status: Option<u16>,
    provider_code: Option<&str>,
    message: &str,
) -> bool {
    if !matches!(status, None | Some(200 | 400 | 422)) {
        return false;
    }
    let msg_lower = message.to_ascii_lowercase();
    let code_lower = provider_code.unwrap_or("").to_ascii_lowercase();
    let combined = format!("{code_lower} {msg_lower}");
    if combined.contains("image_input_error")
        || combined.contains("invalid_image")
        || combined.contains("unsupported_image")
        || combined.contains("vision")
        || combined.contains("multimodal")
    {
        return true;
    }
    combined.contains("image")
        && [
            "invalid",
            "unsupported",
            "corrupt",
            "decode",
            "format",
            "too large",
            "not supported",
            "cannot process",
            "unable to",
            "failed to download",
            "could not process",
            "unknown variant",
            "expected `text`",
        ]
        .iter()
        .any(|kw| combined.contains(kw))
}

/// SSOT classifier for cross-model reasoning/thinking replay rejection errors across
/// `elfin-provider` and `elfin-engine`.
pub fn is_reasoning_replay_rejected_fields(
    status: Option<u16>,
    provider_code: Option<&str>,
    message: &str,
) -> bool {
    if !matches!(status, None | Some(400 | 422)) {
        return false;
    }
    let msg_lower = message.to_ascii_lowercase();
    let code_lower = provider_code.unwrap_or("").to_ascii_lowercase();
    let combined = format!("{code_lower} {msg_lower}");
    if combined.contains("encrypted_content")
        || combined.contains("thought_signature")
        || combined.contains("redacted_thinking")
        || combined.contains("invalid signature")
        || combined.contains("expected `thinking`")
        || combined.contains("expected thinking")
        || combined.contains("must start with a thinking")
    {
        return true;
    }
    (combined.contains("thinking") || combined.contains("reasoning"))
        && [
            "signature",
            "encrypted",
            "decrypt",
            "verify",
            "invalid",
            "not found",
            "corrupt",
            "mismatch",
            "belong",
            "cannot be modified",
            "unsupported",
            "required",
        ]
        .iter()
        .any(|kw| combined.contains(kw))
}

fn extract_error_fields(
    value: Option<&serde_json::Value>,
) -> (Option<String>, Option<String>, Option<String>, Option<u16>) {
    let Some(v) = value else {
        return (None, None, None, None);
    };
    extract_error_fields_depth(v, 0)
}

fn extract_error_fields_depth(
    v: &serde_json::Value,
    depth: usize,
) -> (Option<String>, Option<String>, Option<String>, Option<u16>) {
    let err = match v.get("error") {
        Some(serde_json::Value::String(raw_json)) if depth < 4 => {
            if let Ok(inner_val) = serde_json::from_str::<serde_json::Value>(raw_json) {
                let (c, t, m, s) = extract_error_fields_depth(&inner_val, depth + 1);
                return (
                    c,
                    t,
                    m.or_else(|| Some(truncate_for_error(raw_json, 1024).to_string())),
                    s,
                );
            }
            v
        }
        Some(inner_obj) if inner_obj.is_object() => inner_obj,
        _ => v,
    };

    let extract_str_or_u64 = |field: Option<&serde_json::Value>| -> Option<String> {
        field.and_then(|c| {
            c.as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| c.as_u64().map(|n| n.to_string()))
        })
    };
    let mut code = extract_str_or_u64(err.get("code"));
    let mut err_type = extract_str_or_u64(err.get("type"));
    let mut embedded_status = [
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
    let mut message = err
        .get("message")
        .and_then(|m| m.as_str())
        .map(|m| truncate_for_error(m, 1024).to_string());

    if depth < 4 {
        // Unwrap gateway metadata.raw (e.g. OpenRouter / LiteLLM wrapper envelopes).
        if let Some(raw_meta) = err.get("metadata").and_then(|m| m.get("raw")) {
            let parsed_meta = match raw_meta {
                serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).ok(),
                serde_json::Value::Object(_) => Some(raw_meta.clone()),
                _ => None,
            };
            if let Some(inner_val) = parsed_meta {
                let (ic, it, im, is) = extract_error_fields_depth(&inner_val, depth + 1);
                code = ic.or(code);
                err_type = it.or(err_type);
                message = im.or(message);
                embedded_status = is.or(embedded_status);
            }
        }
        // Unwrap embedded JSON object inside outer wrapper `message` strings (e.g. LiteLLM
        // `"litellm.BadRequestError: OpenAIException - {\"error\":{...}}"`).
        if let Some(msg_str) = err.get("message").and_then(|m| m.as_str()) {
            if let (Some(start), Some(end)) = (msg_str.find('{'), msg_str.rfind('}')) {
                if start < end {
                    if let Ok(inner_val) =
                        serde_json::from_str::<serde_json::Value>(&msg_str[start..=end])
                    {
                        let looks_like_error = inner_val.get("error").is_some()
                            || inner_val.get("message").is_some()
                            || inner_val.get("code").is_some()
                            || inner_val.get("type").is_some();
                        if looks_like_error {
                            let (ic, it, im, is) =
                                extract_error_fields_depth(&inner_val, depth + 1);
                            code = ic.or(code);
                            err_type = it.or(err_type);
                            message = im.or(message);
                            embedded_status = is.or(embedded_status);
                        }
                    }
                }
            }
        }
    }

    (code, err_type, message, embedded_status)
}

fn is_quota_exhausted_error(msg_lower: &str, code_lower: &str) -> bool {
    code_lower.contains("insufficient_quota")
        || code_lower.contains("billing_hard_limit")
        || msg_lower.contains("insufficient_quota")
        || msg_lower.contains("exceeded your current quota")
        || msg_lower.contains("billing hard limit")
}

/// Conservative whitelist for HTTP 403 errors emitted by reverse-proxy / aggregation gateways
/// (e.g. OneAPI / NewAPI) when wrapping a transient upstream status failure (`code =
/// "bad_response_status_code"`, `message = "openai_error"`).
///
/// Any explicit authentication, permission, billing/quota, account-state, or geo/policy signal
/// immediately disqualifies the response so real 403 errors continue to fail fast as `Auth` or
/// `BadRequest`. HTTP 401 is never matched here.
fn is_gateway_wrapped_upstream_403(status: Option<u16>, msg_lower: &str, code_lower: &str) -> bool {
    if status != Some(403) {
        return false;
    }
    const NON_TRANSIENT_MARKERS: &[&str] = &[
        "invalid_api_key",
        "authentication",
        "unauthorized",
        "permission",
        "access_denied",
        "forbidden",
        "invalid_token",
        "api_key",
        "api key",
        "quota",
        "billing",
        "balance",
        "credit",
        "suspended",
        "disabled",
        "banned",
        "country",
        "region",
        "territory",
        "policy",
        "余额",
        "额度",
        "配额",
        "欠费",
        "令牌",
        "密钥",
        "无权",
        "权限",
        "封禁",
        "禁用",
        "地区",
    ];
    if NON_TRANSIENT_MARKERS
        .iter()
        .any(|m| msg_lower.contains(m) || code_lower.contains(m))
    {
        return false;
    }
    if code_lower.contains("bad_response_status_code") {
        return true;
    }
    let gateway_code = code_lower.contains("openai_error")
        || code_lower.contains("new_api_error")
        || code_lower.contains("one_api_error")
        || code_lower.contains("upstream_error");
    let generic_msg = msg_lower.trim().is_empty()
        || msg_lower.trim() == "openai_error"
        || msg_lower.contains("bad response status code")
        || msg_lower.contains("bad_response_status_code");
    gateway_code && generic_msg
}

fn is_context_length_error(msg_lower: &str, code_lower: &str) -> bool {
    code_lower.contains("context_length")
        || code_lower.contains("max_tokens_exceeded")
        || code_lower.contains("string_above_max_length")
        || code_lower.contains("request_too_large")
        || msg_lower.contains("context length")
        || msg_lower.contains("maximum context")
        || msg_lower.contains("prompt is too long")
        || msg_lower.contains("input is too long")
        || msg_lower.contains("too many tokens")
        || msg_lower.contains("exceeds the context window")
        || msg_lower.contains("maximum model length")
        || msg_lower.contains("exceeds the maximum number of tokens")
        || msg_lower.contains("exceed context limit")
        || msg_lower.contains("exceeds context limit")
        || msg_lower.contains("context window exceeded")
        || msg_lower.contains("token limit exceeded")
        || msg_lower.contains("reduce the length of the messages")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_413_insufficient_quota_and_pre_content_idle_timeout_classify_accurately() {
        let too_large = ProviderError::from_http_status(413, "Payload Too Large", None);
        assert_eq!(too_large.kind, ProviderErrorKind::ContextLengthExceeded);

        let quota = ProviderError::from_http_status(
            429,
            r#"{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}"#,
            None,
        );
        assert_eq!(quota.kind, ProviderErrorKind::BadRequest);
        assert!(!quota.is_retryable_before_first_chunk(false));

        let idle_timeout = ProviderError::timeout(TimeoutPhase::Idle, "stalled after heartbeat");
        assert!(idle_timeout.is_retryable_before_first_chunk(false));
    }

    #[test]
    fn gateway_wrapped_403_classifies_as_retryable_upstream_while_real_auth_fails_fast() {
        let gw_http = ProviderError::from_http_status(
            403,
            r#"{"error":{"code":"bad_response_status_code","message":"openai_error","type":"new_api_error"}}"#,
            None,
        );
        assert_eq!(
            gw_http.kind,
            ProviderErrorKind::Upstream { status: Some(403) }
        );
        assert_eq!(gw_http.status, Some(403));
        assert_eq!(
            gw_http.provider_code.as_deref(),
            Some("bad_response_status_code")
        );
        assert!(gw_http.is_retryable_before_first_chunk(false));
        assert!(gw_http
            .kind
            .is_transient_transport_or_upstream(gw_http.status));

        let gw_sse = ProviderError::from_sse_error_object(
            &serde_json::json!({
                "status": 403,
                "code": "bad_response_status_code",
                "message": "openai_error"
            }),
            "fallback",
        );
        assert_eq!(
            gw_sse.kind,
            ProviderErrorKind::Upstream { status: Some(403) }
        );
        assert!(gw_sse.is_retryable_before_first_chunk(false));

        // 401 is NEVER retryable even with gateway code.
        let e401 = ProviderError::from_http_status(
            401,
            r#"{"error":{"code":"bad_response_status_code","message":"openai_error"}}"#,
            None,
        );
        assert_eq!(e401.kind, ProviderErrorKind::Auth);
        assert!(!e401.is_retryable_before_first_chunk(false));

        // Genuine 403 auth, permission, geo, account, and quota errors MUST fail fast.
        for (body, expected_kind) in [
            (
                r#"{"error":{"code":"invalid_api_key","message":"Invalid API key"}}"#,
                ProviderErrorKind::Auth,
            ),
            (
                r#"{"error":{"code":"bad_response_status_code","message":"permission denied for model"}}"#,
                ProviderErrorKind::Auth,
            ),
            (
                r#"{"error":{"type":"forbidden","message":"unsupported_country_region_territory"}}"#,
                ProviderErrorKind::Auth,
            ),
            (
                r#"{"error":{"code":"openai_error","message":"Account suspended"}}"#,
                ProviderErrorKind::Auth,
            ),
            (
                r#"{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}"#,
                ProviderErrorKind::BadRequest,
            ),
            (
                r#"{"error":{"code":"bad_response_status_code","message":"当前令牌余额不足，请充值"}}"#,
                ProviderErrorKind::Auth,
            ),
            ("Forbidden", ProviderErrorKind::Auth),
        ] {
            let err = ProviderError::from_http_status(403, body, None);
            assert_eq!(err.kind, expected_kind, "body={body}");
            assert!(!err.is_retryable_before_first_chunk(false), "body={body}");
            assert!(
                !err.kind.is_transient_transport_or_upstream(err.status),
                "body={body}"
            );
        }
    }
}
