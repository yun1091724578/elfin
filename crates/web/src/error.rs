//! Safe, bounded diagnostics for `elfin-web`, mapped losslessly to Corin ADR 0013 `ErrorPayload`.
//!
//! Invariant: error messages NEVER include request secrets, raw auth headers, or upstream
//! non-success response bodies.

use corin::core::ErrorPayload;
use serde_json::json;
use thiserror::Error;

/// Structured web capability error with explicit Corin error-contract metadata.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}", self.model_text())]
pub struct WebError {
    pub code: String,
    pub retryable: bool,
    pub status: Option<u16>,
    pub retry_after_ms: Option<u64>,
    pub hint: String,
    pub category: &'static str,
    pub certainty: &'static str,
}

impl WebError {
    pub fn new(code: impl Into<String>) -> Self {
        let code = code.into();
        let category = default_category(&code);
        let certainty = default_certainty(&code);
        Self {
            code,
            retryable: false,
            status: None,
            retry_after_ms: None,
            hint: String::new(),
            category,
            certainty,
        }
    }

    pub fn config(msg: impl Into<String>) -> Self {
        Self {
            code: "config_error".to_string(),
            retryable: false,
            status: None,
            retry_after_ms: None,
            hint: msg.into(),
            category: "config",
            certainty: "not_executed",
        }
    }

    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self {
            code: "invalid_input".to_string(),
            retryable: false,
            status: None,
            retry_after_ms: None,
            hint: msg.into(),
            category: "validation",
            certainty: "not_executed",
        }
    }

    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self {
            code: "host_cancel".to_string(),
            retryable: true,
            status: None,
            retry_after_ms: None,
            hint: msg.into(),
            category: "cancel",
            certainty: "unknown",
        }
    }

    pub fn with_retry_after_ms(mut self, ms: Option<u64>) -> Self {
        self.retry_after_ms = ms;
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    pub fn with_certainty(mut self, certainty: &'static str) -> Self {
        self.certainty = certainty;
        self
    }

    /// Model-facing diagnostic text: `code [(HTTP status)][: hint]`.
    pub fn model_text(&self) -> String {
        let base = match self.status {
            Some(status) => format!("{} (HTTP {status})", self.code),
            None => self.code.clone(),
        };
        if self.hint.is_empty() {
            base
        } else {
            format!("{base}: {}", self.hint)
        }
    }

    /// Encode into a Corin ADR 0013 structured `ErrorPayload` preserving exact code, retry
    /// classification, HTTP status, and hint for `TraceSink` and `tools@1` bridges.
    pub fn to_error_payload(&self) -> ErrorPayload {
        let wire_code = if self.code == "host_cancel" {
            "host_cancel".to_string()
        } else if self.code.starts_with("web.") {
            self.code.clone()
        } else {
            format!("web.{}", self.code)
        };
        let retry = if self.retryable { "safe" } else { "never" };
        let mut detail = json!({
            "web_code": self.code,
            "retryable": self.retryable,
        });
        if let Some(ms) = self.retry_after_ms {
            detail["retry_after_ms"] = json!(ms);
        }
        if let Some(status) = self.status {
            detail["status"] = json!(status);
        }
        if !self.hint.is_empty() {
            detail["hint"] = json!(self.hint);
        }
        ErrorPayload::new(self.model_text())
            .with_code(wire_code)
            .with_category(self.category)
            .with_certainty(self.certainty)
            .with_retry(retry)
            .with_detail(detail)
    }
}

fn default_category(code: &str) -> &'static str {
    match code {
        "host_cancel" => "cancel",
        "search_timeout" | "fetch_timeout" | "queue_timeout" => "timeout",
        "origin_denied"
        | "http_not_allowed"
        | "origin_not_allowed"
        | "private_address_blocked"
        | "egress_blocked_in_test"
        | "capability_disabled" => "permission",
        "invalid_input" | "invalid_url" | "invalid_request" | "budget_too_small" => "validation",
        "config_error" => "config",
        "call_budget_exceeded" | "exa_rate_limited" => "rate_limit",
        "dns_failure" | "connection_failed" | "proxy_ipv6_unsupported" => "network",
        _ => "upstream",
    }
}

fn default_certainty(code: &str) -> &'static str {
    match code {
        "invalid_input"
        | "invalid_url"
        | "invalid_request"
        | "origin_denied"
        | "http_not_allowed"
        | "origin_not_allowed"
        | "private_address_blocked"
        | "egress_blocked_in_test"
        | "capability_disabled"
        | "call_budget_exceeded"
        | "queue_timeout"
        | "config_error"
        | "non_ascii_header"
        | "request_too_large"
        | "dns_failure"
        | "proxy_ipv6_unsupported" => "not_executed",
        _ => "unknown",
    }
}

pub type WebResult<T> = std::result::Result<T, WebError>;
