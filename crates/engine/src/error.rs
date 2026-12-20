pub use elfin_ir::engine::{EngineError, EngineErrorKind, EngineRemoteError, EngineResult};
use elfin_ir::ProviderErrorKind;

/// Extension trait adapting pure Tier-0 [`EngineError`] into Corin ADR 0004
/// [`corin::core::ErrorPayload`].
pub trait EngineErrorExt {
    fn to_abi_error_payload(&self) -> corin::core::ErrorPayload;
}

impl EngineErrorExt for EngineError {
    fn to_abi_error_payload(&self) -> corin::core::ErrorPayload {
        to_abi_error_payload(self)
    }
}

/// Convert an [`EngineError`] into a structured Corin ADR 0004 [`corin::core::ErrorPayload`].
pub fn to_abi_error_payload(err: &EngineError) -> corin::core::ErrorPayload {
    if let Some(remote) = &err.remote {
        return corin::core::ErrorPayload::new(remote.error.clone())
            .with_code(remote.code.clone())
            .with_category(remote.category.clone())
            .with_certainty(remote.certainty.clone())
            .with_retry(remote.retry.clone())
            .with_detail(remote.detail.clone());
    }
    let code = match err.kind {
        EngineErrorKind::BadRequest => "engine.bad_request",
        EngineErrorKind::Config => "engine.config",
        EngineErrorKind::SessionBusy => "engine.session_busy",
        EngineErrorKind::SessionNotFound => "engine.session_not_found",
        EngineErrorKind::QueueFull => "engine.queue_full",
        EngineErrorKind::ResourceExhausted => "engine.resource_exhausted",
        EngineErrorKind::Cancelled => "engine.cancelled",
        EngineErrorKind::ProviderError => "engine.provider_error",
        EngineErrorKind::Protocol => "engine.protocol",
        EngineErrorKind::LifecycleUnavailable => "engine.lifecycle_unavailable",
    };
    let category = match err.kind {
        EngineErrorKind::Cancelled => "cancel",
        EngineErrorKind::Protocol => "protocol",
        EngineErrorKind::LifecycleUnavailable => "lifecycle",
        EngineErrorKind::BadRequest
        | EngineErrorKind::Config
        | EngineErrorKind::SessionBusy
        | EngineErrorKind::SessionNotFound
        | EngineErrorKind::QueueFull
        | EngineErrorKind::ResourceExhausted
        | EngineErrorKind::ProviderError => "business",
    };
    // Per Corin ADR 0003, business rejections after entering the engine method carry `reported`,
    // while cancellation/protocol/lifecycle/provider errors carry `unknown`.
    let certainty = match err.kind {
        EngineErrorKind::BadRequest
        | EngineErrorKind::Config
        | EngineErrorKind::SessionBusy
        | EngineErrorKind::SessionNotFound
        | EngineErrorKind::QueueFull
        | EngineErrorKind::ResourceExhausted => "reported",
        EngineErrorKind::Cancelled
        | EngineErrorKind::ProviderError
        | EngineErrorKind::Protocol
        | EngineErrorKind::LifecycleUnavailable => "unknown",
    };
    let retry = match err.kind {
        EngineErrorKind::BadRequest
        | EngineErrorKind::Config
        | EngineErrorKind::SessionNotFound => "never",
        EngineErrorKind::SessionBusy | EngineErrorKind::QueueFull => "safe",
        EngineErrorKind::ResourceExhausted
        | EngineErrorKind::Cancelled
        | EngineErrorKind::ProviderError
        | EngineErrorKind::Protocol
        | EngineErrorKind::LifecycleUnavailable => "unknown",
    };
    let detail = serde_json::json!({
        "kind": err.kind,
        "message": err.message,
        "provider_kind": err.provider_kind,
    });
    corin::core::ErrorPayload::new(err.message.clone())
        .with_code(code)
        .with_category(category)
        .with_certainty(certainty)
        .with_retry(retry)
        .with_detail(detail)
}

/// Preserve a downstream service's exact failure envelope while retaining the local
/// `EngineErrorKind` for recovery and domain-level `RunResult` classification.
pub(crate) fn preserve_remote_error(
    mut err: EngineError,
    payload: &corin::core::ErrorPayload,
) -> EngineError {
    if payload.code != "unknown" {
        err.remote = Some(Box::new(EngineRemoteError {
            code: payload.code.clone(),
            category: payload.category.clone(),
            certainty: payload.certainty.clone(),
            retry: payload.retry.clone(),
            error: payload.error.clone(),
            detail: payload.detail.clone(),
        }));
    }
    err
}

pub(crate) struct ClassifiedProviderCallError {
    pub(crate) kind: ProviderErrorKind,
    pub(crate) message: String,
    pub(crate) status: Option<u16>,
    pub(crate) provider_code: Option<String>,
    pub(crate) retry_after_ms: Option<u64>,
}

/// Extract a best-effort [`ProviderErrorKind`], human-readable message, optional HTTP status,
/// optional upstream `provider_code`, and optional `retry_after_ms` from an opaque Corin service
/// call error returned by `provider@1`, walking the full `Error::source()` chain.
pub(crate) fn classify_provider_call_error(
    err: &corin::core::Error,
) -> ClassifiedProviderCallError {
    let payload = corin::core::to_error_payload(err.as_ref());
    let status = payload
        .detail
        .get("status")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok());
    let provider_code = payload
        .detail
        .get("provider_code")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let retry_after_ms = payload
        .detail
        .get("retry_after_ms")
        .and_then(|v| v.as_u64());
    #[derive(serde::Deserialize)]
    struct ProviderDetail {
        kind: ProviderErrorKind,
    }
    if let Some(ProviderDetail { kind }) = payload
        .detail
        .as_object()
        .and_then(|_| payload.detail_as().ok())
    {
        return ClassifiedProviderCallError {
            kind,
            message: payload.error,
            status,
            provider_code,
            retry_after_ms,
        };
    }
    let kind = match payload.code.as_str() {
        "provider.auth" => ProviderErrorKind::Auth,
        "provider.rate_limited" => ProviderErrorKind::RateLimited,
        "provider.context_length_exceeded" => ProviderErrorKind::ContextLengthExceeded,
        "provider.bad_request" => ProviderErrorKind::BadRequest,
        "provider.model_not_found" => ProviderErrorKind::ModelNotFound,
        "provider.config" => ProviderErrorKind::Config,
        "provider.upstream" => ProviderErrorKind::Upstream { status },
        "provider.cancelled" | "host_cancel" | "corin.stream.cancelled" => {
            ProviderErrorKind::Cancelled
        }
        "provider.network" => ProviderErrorKind::Network,
        "provider.timeout.first_chunk" => ProviderErrorKind::Timeout {
            phase: elfin_ir::TimeoutPhase::FirstChunk,
        },
        "provider.timeout.idle" => ProviderErrorKind::Timeout {
            phase: elfin_ir::TimeoutPhase::Idle,
        },
        "provider.timeout.total" | "HOST_TIMEOUT" => ProviderErrorKind::Timeout {
            phase: elfin_ir::TimeoutPhase::Total,
        },
        "provider.empty_response.premature_eof" => ProviderErrorKind::EmptyResponse {
            reason: elfin_ir::EmptyResponseReason::PrematureEof,
        },
        "provider.empty_response.no_content" => ProviderErrorKind::EmptyResponse {
            reason: elfin_ir::EmptyResponseReason::NoContent,
        },
        _ if payload.category == "cancel" => ProviderErrorKind::Cancelled,
        _ => ProviderErrorKind::Protocol,
    };
    ClassifiedProviderCallError {
        kind,
        message: payload.error,
        status,
        provider_code,
        retry_after_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::{Error, ErrorPayload};
    use serde_json::json;

    #[test]
    fn old_or_unknown_provider_details_preserve_code_fallback_and_optional_fields() {
        for detail in [
            json!(null),
            json!([{"kind":"cancelled"}]),
            json!({"kind":7}),
            json!({"kind":{"kind":"future"}}),
        ] {
            let err: Error = Box::new(
                ErrorPayload::new("busy")
                    .with_code("provider.rate_limited")
                    .with_detail(detail),
            );
            assert!(matches!(
                classify_provider_call_error(&err).kind,
                ProviderErrorKind::RateLimited
            ));
        }
        let err: Error = Box::new(ErrorPayload::new("busy").with_code("future").with_detail(json!({
            "kind":{"kind":"rate_limited"}, "status":429, "provider_code":"busy", "retry_after_ms":820
        })));
        let parsed = classify_provider_call_error(&err);
        assert!(matches!(parsed.kind, ProviderErrorKind::RateLimited));
        assert_eq!(parsed.status, Some(429));
        assert_eq!(parsed.provider_code.as_deref(), Some("busy"));
        assert_eq!(parsed.retry_after_ms, Some(820));
    }
}
