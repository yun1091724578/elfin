//! Create the provider request and classify errors before the stream opens.
use crate::{
    error::classify_provider_call_error, run::state::RunState, session::SessionCoordinator,
};
use corin::core::{CallOptions, Ctx};
use elfin_contracts::ProviderContractClient;
use elfin_ir::{
    AssistantMessage, AssistantMessageEvent, Context, ModelRef, ProviderCallRequest,
    ProviderErrorKind, WireStreamOptions,
};
pub(crate) struct ProviderFailure {
    pub(super) kind: ProviderErrorKind,
    pub(super) message: String,
    pub(super) status: Option<u16>,
    pub(super) provider_code: Option<String>,
    pub(super) retry_after_ms: Option<u64>,
    pub(super) partial: Option<AssistantMessage>,
    pub(super) withdrawn_chars: usize,
    pub(super) answer_text_exposed: bool,
    pub(super) tool_calls_observed: bool,
    pub(super) from_error_event: bool,
}

pub(crate) enum ProviderStreamOutcome {
    Done(AssistantMessage),
    ProviderError(ProviderFailure),
    Steered {
        withdrawn_chars: usize,
        llm_called: bool,
    },
    Cancelled {
        partial: Option<AssistantMessage>,
        withdrawn_chars: usize,
    },
    WallTimeExceeded {
        withdrawn_chars: usize,
    },
}

pub(crate) struct TurnCallParams<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) coordinator: &'a SessionCoordinator,
    pub(crate) model_alias: Option<&'a str>,
    pub(crate) provider_options: &'a WireStreamOptions,
    pub(crate) correlation_id: Option<&'a str>,
    pub(crate) turn: u32,
}

pub(super) fn open_provider_stream(
    ctx: &Ctx,
    params: &TurnCallParams<'_>,
    context: &Context,
    state: &RunState,
) -> std::result::Result<
    corin::core::TypedAsyncStream<AssistantMessageEvent>,
    Box<ProviderStreamOutcome>,
> {
    if state.budget.is_cancelled() {
        return Err(Box::new(ProviderStreamOutcome::Cancelled {
            partial: None,
            withdrawn_chars: 0,
        }));
    }
    if state.budget.is_wall_time_expired() {
        return Err(Box::new(ProviderStreamOutcome::WallTimeExceeded {
            withdrawn_chars: 0,
        }));
    }
    let mut effective_options = params.provider_options.clone();
    if effective_options.max_tokens.is_none() {
        effective_options.max_tokens = state.model_max_output_tokens;
    }
    if state.strip_reasoning {
        effective_options.reasoning_effort = None;
        effective_options.disable_reasoning = true;
    }
    let call_req = ProviderCallRequest {
        model: params.model_alias.map(|s| ModelRef::Alias(s.to_string())),
        context: context.clone(),
        options: effective_options,
    };

    let mut call_opts = CallOptions::new().with_cancel(state.budget.cancel_token().clone());
    if let Some(cid) = params.correlation_id {
        call_opts = call_opts.with_correlation_id(cid);
    }
    let open_res = ProviderContractClient::new(ctx)
        .with_options(call_opts)
        .stream(call_req);
    open_res.map_err(|err| {
        if state.budget.is_cancelled() {
            return Box::new(ProviderStreamOutcome::Cancelled {
                partial: None,
                withdrawn_chars: 0,
            });
        }
        if state.budget.is_wall_time_expired() {
            return Box::new(ProviderStreamOutcome::WallTimeExceeded { withdrawn_chars: 0 });
        }
        let classified = classify_provider_call_error(&err);
        Box::new(ProviderStreamOutcome::ProviderError(ProviderFailure {
            kind: classified.kind,
            message: classified.message,
            status: classified.status,
            provider_code: classified.provider_code,
            retry_after_ms: classified.retry_after_ms,
            partial: None,
            withdrawn_chars: 0,
            answer_text_exposed: false,
            tool_calls_observed: false,
            from_error_event: false,
        }))
    })
}
