pub use cordis_agent_ir::error::*;

/// Extension trait adapting pure Tier-0 [`ProviderError`] into Cordis ADR 0004
/// [`cordis::abi::ErrorPayload`].
pub trait ProviderErrorExt {
    /// Convert this error into a Cordis ADR 0004 [`cordis::abi::ErrorPayload`] so the Cordis
    /// host propagates structured `code`, `category`, `certainty`, `retry`, and `detail` fields
    /// to T2 callers.
    ///
    /// Intentional ADR 0004 deviation: `ErrorPayload.error` retains the inner JSON string from
    /// [`ProviderError::to_wire_json`] (rather than plain human-readable text) so both legacy
    /// string-based T2 callers and `StreamSink::fail(String)` (used by streaming calls such as
    /// `call_stream("complete")`) preserve machine-readable error metadata. The plain human-readable
    /// message is always available at `detail.message`.
    fn to_abi_error_payload(&self) -> cordis::abi::ErrorPayload;
}

impl ProviderErrorExt for ProviderError {
    fn to_abi_error_payload(&self) -> cordis::abi::ErrorPayload {
        to_abi_error_payload(self)
    }
}

/// Convert a [`ProviderError`] into a Cordis ADR 0004 [`cordis::abi::ErrorPayload`].
pub fn to_abi_error_payload(err: &ProviderError) -> cordis::abi::ErrorPayload {
    let code = match err.kind {
        ProviderErrorKind::Auth => "provider.auth",
        ProviderErrorKind::RateLimited => "provider.rate_limited",
        ProviderErrorKind::ContextLengthExceeded => "provider.context_length_exceeded",
        ProviderErrorKind::BadRequest => "provider.bad_request",
        ProviderErrorKind::ModelNotFound => "provider.model_not_found",
        ProviderErrorKind::Config => "provider.config",
        ProviderErrorKind::Cancelled => "provider.cancelled",
        ProviderErrorKind::Timeout {
            phase: TimeoutPhase::FirstChunk,
        } => "provider.timeout.first_chunk",
        ProviderErrorKind::Timeout {
            phase: TimeoutPhase::Idle,
        } => "provider.timeout.idle",
        ProviderErrorKind::Timeout {
            phase: TimeoutPhase::Total,
        } => "provider.timeout.total",
        ProviderErrorKind::EmptyResponse {
            reason: EmptyResponseReason::PrematureEof,
        } => "provider.empty_response.premature_eof",
        ProviderErrorKind::EmptyResponse {
            reason: EmptyResponseReason::NoContent,
        } => "provider.empty_response.no_content",
        ProviderErrorKind::Network => "provider.network",
        ProviderErrorKind::Protocol => "provider.protocol",
        ProviderErrorKind::Upstream { .. } => "provider.upstream",
    };
    let category = match err.kind {
        ProviderErrorKind::Timeout { .. } => "timeout",
        ProviderErrorKind::Cancelled => "cancel",
        ProviderErrorKind::Protocol => "protocol",
        ProviderErrorKind::Network => "unknown",
        ProviderErrorKind::Auth
        | ProviderErrorKind::RateLimited
        | ProviderErrorKind::ContextLengthExceeded
        | ProviderErrorKind::BadRequest
        | ProviderErrorKind::ModelNotFound
        | ProviderErrorKind::Config
        | ProviderErrorKind::Upstream { .. }
        | ProviderErrorKind::EmptyResponse { .. } => "business",
    };
    // Per Cordis ADR 0003, `not_executed` is reserved exclusively for pre-dispatch
    // rejections before entering the target business method. Once ProviderService itself
    // returns an error, the method has been entered — report `reported` for explicit
    // provider/upstream errors and `unknown` for ambiguous transport/timeout failures.
    let certainty = match err.kind {
        ProviderErrorKind::BadRequest
        | ProviderErrorKind::Config
        | ProviderErrorKind::ModelNotFound
        | ProviderErrorKind::Auth
        | ProviderErrorKind::RateLimited
        | ProviderErrorKind::ContextLengthExceeded
        | ProviderErrorKind::Upstream { .. } => "reported",
        ProviderErrorKind::Timeout { .. }
        | ProviderErrorKind::Network
        | ProviderErrorKind::Protocol
        | ProviderErrorKind::Cancelled
        | ProviderErrorKind::EmptyResponse { .. } => "unknown",
    };
    let retry = match err.kind {
        ProviderErrorKind::BadRequest
        | ProviderErrorKind::Config
        | ProviderErrorKind::ModelNotFound
        | ProviderErrorKind::Auth
        | ProviderErrorKind::ContextLengthExceeded => "never",
        ProviderErrorKind::RateLimited => "safe",
        ProviderErrorKind::Timeout { .. }
        | ProviderErrorKind::Network
        | ProviderErrorKind::Protocol
        | ProviderErrorKind::Cancelled
        | ProviderErrorKind::Upstream { .. }
        | ProviderErrorKind::EmptyResponse { .. } => "unknown",
    };
    let detail = serde_json::json!({
        "kind": err.kind,
        "message": err.message,
        "status": err.status,
        "provider_code": err.provider_code,
        "retry_after_ms": err.retry_after.map(|d| d.as_millis() as u64),
    });
    cordis::abi::ErrorPayload::new(err.to_wire_json())
        .with_code(code)
        .with_category(category)
        .with_certainty(certainty)
        .with_retry(retry)
        .with_detail(detail)
}
