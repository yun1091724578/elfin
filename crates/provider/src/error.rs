pub use elfin_ir::error::*;

/// Extension trait adapting pure Tier-0 [`ProviderError`] into Corin ADR 0004
/// [`corin::core::ErrorPayload`].
pub trait ProviderErrorExt {
    /// Convert this error into a Corin ADR 0004 [`corin::core::ErrorPayload`] so
    /// `call_iface`, `call_iface_stream` (via `StreamSink::fail_error_payload` /
    /// `fail_after_drain_payload`), and T1 `TraceSink` propagate structured `code`, `category`,
    /// `certainty`, `retry`, and `detail` fields with plain human-readable text in
    /// `ErrorPayload.error`.
    fn to_abi_error_payload(&self) -> corin::core::ErrorPayload;
}

impl ProviderErrorExt for ProviderError {
    fn to_abi_error_payload(&self) -> corin::core::ErrorPayload {
        to_abi_error_payload(self)
    }
}

/// Convert a [`ProviderError`] into a Corin ADR 0004 [`corin::core::ErrorPayload`].
pub fn to_abi_error_payload(err: &ProviderError) -> corin::core::ErrorPayload {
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
    // Per Corin ADR 0003, `not_executed` is reserved exclusively for pre-dispatch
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
    #[derive(serde::Serialize)]
    struct ProviderDetail<'a> {
        kind: &'a ProviderErrorKind,
        message: &'a str,
        status: Option<u16>,
        provider_code: Option<&'a str>,
        retry_after_ms: Option<u64>,
    }
    let detail = ProviderDetail {
        kind: &err.kind,
        message: &err.message,
        status: err.status,
        provider_code: err.provider_code.as_deref(),
        retry_after_ms: err
            .retry_after
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
    };
    let payload = || {
        corin::core::ErrorPayload::new(err.message.clone())
            .with_code(code)
            .with_category(category)
            .with_certainty(certainty)
            .with_retry(retry)
    };
    payload()
        .try_with_detail(detail)
        .unwrap_or_else(|_| payload())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_rate_limit_matches_legacy_provider_envelope() {
        let mut err = ProviderError::new(ProviderErrorKind::RateLimited, "busy");
        err.status = Some(429);
        err.provider_code = Some("overloaded".into());
        err.retry_after = Some(std::time::Duration::from_millis(820));
        let payload = err.to_abi_error_payload();
        let legacy = corin::core::ErrorPayload::new("busy")
            .with_code("provider.rate_limited")
            .with_category("business")
            .with_certainty("reported")
            .with_retry("safe")
            .with_detail(serde_json::json!({
                "kind": {"kind":"rate_limited"}, "message":"busy", "status":429,
                "provider_code":"overloaded", "retry_after_ms":820
            }));
        assert_eq!(payload.to_json(), legacy.to_json());
    }
}
