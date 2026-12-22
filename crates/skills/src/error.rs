//! Structured domain errors for `elfin-skills` mapped to Corin ADR 0013/0015 `ErrorPayload`,
//! plus the single audited `run_tracked_blocking_io` offload boundary for Theorem 63 drain safety.

use corin::core::{BlockingError, CancelToken, ErrorPayload};
use thiserror::Error;

pub type SkillsResult<T> = std::result::Result<T, SkillsError>;

#[derive(Debug, Error)]
pub enum SkillsError {
    #[error("invalid skills configuration: {0}")]
    Config(String),
    #[error("skill not found: {0}")]
    NotFound(String),
    #[error("project skills are not trusted: {0}")]
    UntrustedProject(String),
    #[error("skill resource path denied: {0}")]
    PathDenied(String),
    #[error("skill resource rejected as binary or invalid UTF-8: {0}")]
    BinaryRejected(String),
    #[error("invalid skill markdown: {0}")]
    Parse(String),
    #[error("invalid skill input: {0}")]
    InvalidInput(String),
    #[error("skills operation cancelled: {0}")]
    Cancelled(String),
    #[error("skills I/O failure: {0}")]
    Io(String),
    #[error("skills internal failure: {0}")]
    Internal(String),
}

impl SkillsError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "skills.config",
            Self::NotFound(_) => "skills.not_found",
            Self::UntrustedProject(_) => "skills.untrusted_project",
            Self::PathDenied(_) => "skills.path_denied",
            Self::BinaryRejected(_) => "skills.binary_rejected",
            Self::Parse(_) => "skills.parse",
            Self::InvalidInput(_) => "skills.invalid_input",
            Self::Cancelled(_) => "host_cancel",
            Self::Io(_) => "skills.io",
            Self::Internal(_) => "skills.internal",
        }
    }

    pub fn to_error_payload(&self) -> ErrorPayload {
        self.to_error_payload_with_certainty("not_executed")
    }

    /// Map this domain error to a Corin ADR 0013 `ErrorPayload` with explicit execution certainty.
    /// Whenever `certainty != "not_executed"` (e.g. failure or cancellation after a side-effecting
    /// trust-store write may have started), `retry` is forced to `"never"`.
    pub fn to_error_payload_with_certainty(&self, certainty: &'static str) -> ErrorPayload {
        let (category, base_retry) = match self {
            Self::Cancelled(_) => ("cancel", "safe"),
            Self::UntrustedProject(_) | Self::PathDenied(_) => ("permission", "never"),
            Self::Config(_)
            | Self::NotFound(_)
            | Self::BinaryRejected(_)
            | Self::Parse(_)
            | Self::InvalidInput(_) => ("domain", "never"),
            Self::Io(_) => ("io", "safe"),
            Self::Internal(_) => ("internal", "never"),
        };
        let retry = if certainty == "not_executed" {
            base_retry
        } else {
            "never"
        };
        let skills_code = self.code().strip_prefix("skills.").unwrap_or(self.code());
        ErrorPayload::new(self.to_string())
            .with_code(self.code())
            .with_category(category)
            .with_certainty(certainty)
            .with_retry(retry)
            .with_detail(serde_json::json!({
                "skills_code": skills_code,
                "retryable": retry == "safe",
            }))
    }
}

/// Single audited blocking-I/O offload helper backed by [`corin::core::run_tracked_blocking_io`].
///
/// Preserves Theorem 63 `Fiber::unload` drain guarantees, propagates `&CancelToken` into blocking
/// closures, distinguishes `BlockingError::Failed` (internal error, never disguised as cancel),
/// and enforces ADR 0013 `certainty = "unknown"` when side-effecting work fails or cancels in flight.
pub(crate) async fn run_tracked_io<T, F>(
    cancel: CancelToken,
    side_effecting: bool,
    op: F,
) -> std::result::Result<T, Box<ErrorPayload>>
where
    T: Send + 'static,
    F: FnOnce(&CancelToken) -> SkillsResult<T> + Send + 'static,
{
    match corin::core::run_tracked_blocking_io(cancel, op).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => {
            let certainty = if side_effecting
                && matches!(
                    err,
                    SkillsError::Io(_) | SkillsError::Cancelled(_) | SkillsError::Internal(_)
                ) {
                "unknown"
            } else {
                "not_executed"
            };
            Err(Box::new(err.to_error_payload_with_certainty(certainty)))
        }
        Err(BlockingError::CancelledBeforeStart(msg)) => Err(Box::new(
            SkillsError::Cancelled(msg).to_error_payload_with_certainty("not_executed"),
        )),
        Err(BlockingError::CancelledInFlight(msg)) => {
            let certainty = if side_effecting {
                "unknown"
            } else {
                "not_executed"
            };
            Err(Box::new(
                SkillsError::Cancelled(msg).to_error_payload_with_certainty(certainty),
            ))
        }
        Err(BlockingError::Failed(msg)) => {
            let certainty = if side_effecting {
                "unknown"
            } else {
                "not_executed"
            };
            Err(Box::new(
                SkillsError::Internal(msg).to_error_payload_with_certainty(certainty),
            ))
        }
    }
}
