//! Typed error taxonomy and Cordis ABI error mapping for `elfin-context` (`context@1`).

use cordis::core::ErrorPayload;
use thiserror::Error;

pub const ERROR_CODE_CONFIG: &str = "context.config";
pub const ERROR_CODE_CANCELLED: &str = "context.cancelled";
pub const ERROR_CODE_SUMMARIZE_FAILED: &str = "context.summarize_failed";
pub const ERROR_CODE_OVERFLOW_UNRECOVERABLE: &str = "context.overflow_unrecoverable";
pub const ERROR_CODE_PROTOCOL: &str = "context.protocol";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextErrorKind {
    Config,
    Cancelled,
    SummarizeFailed,
    OverflowUnrecoverable,
    Protocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct ContextError {
    pub kind: ContextErrorKind,
    pub message: String,
}

impl ContextError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self {
            kind: ContextErrorKind::Config,
            message: msg.into(),
        }
    }

    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self {
            kind: ContextErrorKind::Cancelled,
            message: msg.into(),
        }
    }

    pub fn summarize_failed(msg: impl Into<String>) -> Self {
        Self {
            kind: ContextErrorKind::SummarizeFailed,
            message: msg.into(),
        }
    }

    pub fn overflow_unrecoverable(msg: impl Into<String>) -> Self {
        Self {
            kind: ContextErrorKind::OverflowUnrecoverable,
            message: msg.into(),
        }
    }

    pub fn protocol(msg: impl Into<String>) -> Self {
        Self {
            kind: ContextErrorKind::Protocol,
            message: msg.into(),
        }
    }
}

pub type ContextResult<T> = std::result::Result<T, ContextError>;

/// Map a [`ContextError`] onto a structured Cordis [`ErrorPayload`].
pub fn to_abi_error_payload(err: ContextError) -> ErrorPayload {
    match err.kind {
        ContextErrorKind::Config => ErrorPayload::new(err.message)
            .with_code(ERROR_CODE_CONFIG)
            .with_category("bad_request")
            .with_certainty("not_executed")
            .with_retry("never"),
        ContextErrorKind::Cancelled => ErrorPayload::new(err.message)
            .with_code(ERROR_CODE_CANCELLED)
            .with_category("cancel")
            .with_certainty("not_executed")
            .with_retry("safe"),
        ContextErrorKind::SummarizeFailed => ErrorPayload::new(err.message)
            .with_code(ERROR_CODE_SUMMARIZE_FAILED)
            .with_category("upstream")
            .with_certainty("not_executed")
            .with_retry("safe"),
        ContextErrorKind::OverflowUnrecoverable => ErrorPayload::new(err.message)
            .with_code(ERROR_CODE_OVERFLOW_UNRECOVERABLE)
            .with_category("bad_request")
            .with_certainty("not_executed")
            .with_retry("never"),
        ContextErrorKind::Protocol => ErrorPayload::new(err.message)
            .with_code(ERROR_CODE_PROTOCOL)
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("never"),
    }
}
