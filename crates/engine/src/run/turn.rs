//! Single-turn `provider@1::stream` invocation, streaming `PartialAccumulator`, immediate
//! mid-stream steer wakeup, `TurnWithdrawn` emission, persistent recovery, and post-turn
//! `RouteAction` execution (ADR 0002 §3 `turn.rs`).

use crate::budget::AbortReason;
use crate::error::{classify_provider_call_error, EngineError};
use crate::policy::context::{context_byte_size, sanitize_context_for_recovery};
use crate::policy::UsageCheckpoint;
use crate::run::accumulator::PartialAccumulator;
use crate::run::recovery::{
    classify_provider_error_recovery, wait_mid_stream_retry_backoff, RecoveryDecision,
    RecoveryInput, RetryBackoffOutcome,
};
use crate::run::route::{
    canonicalize_and_extract_tool_calls_with_used, classify_turn_output_shape, route_done_message,
    strip_all_tool_calls, RouteAction,
};
use crate::run::settle::TurnDirective;
use crate::run::state::{FrozenRunPlan, RunState};
use crate::run::tool_phase::{recover_truncated_tools, run_tool_phase, ToolPhaseContext};
use crate::run::turn_context::{
    add_partial_usage, assemble_context, attach_ephemeral_turn_hint, emit_turn_withdrawn_if_needed,
    record_partial_turn_usage, record_turn_usage, retry_context_after_overflow,
    settle_steered_turn, ContextStep, TurnContextEnv,
};
use crate::session::{Clock, SessionCoordinator};
use corin::core::{CallOptions, Ctx};
use elfin_contracts::ProviderContractClient;
use elfin_ir::{
    context_request_fingerprint, AgentEvent, AssistantMessage, AssistantMessageEvent,
    BudgetExceededReason, CompactionStage, Context, ModelRef, ProviderCallRequest,
    ProviderErrorKind, StopReason, WireStreamOptions,
};

/// Bound the wait for normal close after Done or transport failure after Error.
const TRANSPORT_SETTLE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Maximum consecutive recoveries when a reasoning model hits `StopReason::Length` during internal
/// `Thinking` before emitting any visible `Text` or `ToolCall`.
const MAX_THINKING_TRUNCATION_RECOVERIES: u32 = 2;

const THINKING_TRUNCATED_RECOVERY_HINT: &str = "<thinking_truncated>Your previous response exhausted the output token limit during internal reasoning before emitting a tool call or visible answer. Keep your reasoning brief and directly emit your next tool call or concise final response.</thinking_truncated>";

pub(crate) struct ProviderFailure {
    kind: ProviderErrorKind,
    message: String,
    status: Option<u16>,
    provider_code: Option<String>,
    retry_after_ms: Option<u64>,
    partial: Option<AssistantMessage>,
    withdrawn_chars: usize,
    answer_text_exposed: bool,
    from_error_event: bool,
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

fn open_provider_stream(
    ctx: &Ctx,
    params: &TurnCallParams<'_>,
    context: &Context,
    state: &RunState,
) -> std::result::Result<corin::core::AsyncStream, Box<ProviderStreamOutcome>> {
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
            from_error_event: false,
        }))
    })
}

pub(crate) async fn call_provider_turn(
    ctx: &Ctx,
    params: TurnCallParams<'_>,
    context: &Context,
    clock: &dyn Clock,
    state: &mut RunState,
) -> ProviderStreamOutcome {
    let can_steer_interrupt = state.budget.can_continue_after_current_turn();
    if !state.budget.is_aborted() && params.coordinator.has_pending_steer(params.session_id) {
        return ProviderStreamOutcome::Steered {
            withdrawn_chars: 0,
            llm_called: false,
        };
    }

    let mut provider_stream = match open_provider_stream(ctx, &params, context, state) {
        Ok(stream) => stream,
        Err(outcome) => return *outcome,
    };

    let steer_notify = can_steer_interrupt
        .then(|| params.coordinator.steer_notify(params.session_id))
        .flatten();

    let mut acc = PartialAccumulator::default();
    let mut pending_error: Option<ProviderFailure> = None;
    let mut error_settle_deadline: Option<tokio::time::Instant> = None;
    let mut usage_recorded = false;

    loop {
        if can_steer_interrupt
            && pending_error.is_none()
            && !state.budget.is_aborted()
            && params.coordinator.has_pending_steer(params.session_id)
        {
            drop(provider_stream);
            let withdrawn_chars = acc.streamed_text_chars();
            let partial = acc.snapshot(StopReason::Aborted, clock);
            if !usage_recorded {
                add_partial_usage(state, &partial);
            }
            return ProviderStreamOutcome::Steered {
                withdrawn_chars,
                llm_called: true,
            };
        }

        let next_item = tokio::select! {
            biased;
            _ = state.budget.cancelled() => {
                drop(provider_stream);
                if let Some(failure) = pending_error.take() {
                    return ProviderStreamOutcome::ProviderError(failure);
                }
                let withdrawn_chars = acc.streamed_text_chars();
                let partial = acc.snapshot(StopReason::Aborted, clock);
                if !usage_recorded {
                    add_partial_usage(state, &partial);
                }
                return ProviderStreamOutcome::Cancelled {
                    partial,
                    withdrawn_chars,
                };
            }
            _ = state.budget.wait_wall_deadline() => {
                drop(provider_stream);
                if let Some(failure) = pending_error.take() {
                    return ProviderStreamOutcome::ProviderError(failure);
                }
                let withdrawn_chars = acc.streamed_text_chars();
                let partial = acc.snapshot(StopReason::Aborted, clock);
                if !usage_recorded {
                    add_partial_usage(state, &partial);
                }
                return ProviderStreamOutcome::WallTimeExceeded { withdrawn_chars };
            }
            _ = async {
                match (steer_notify.as_ref(), pending_error.is_none()) {
                    (Some(notify), true) => notify.notified().await,
                    _ => std::future::pending::<()>().await,
                }
            } => {
                if params.coordinator.has_pending_steer(params.session_id) {
                    drop(provider_stream);
                    let withdrawn_chars = acc.streamed_text_chars();
                    let partial = acc.snapshot(StopReason::Aborted, clock);
                    if !usage_recorded {
                        add_partial_usage(state, &partial);
                    }
                    return ProviderStreamOutcome::Steered {
                        withdrawn_chars,
                        llm_called: true,
                    };
                }
                continue;
            }
            _ = async {
                match error_settle_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                drop(provider_stream);
                if let Some(failure) = pending_error.take() {
                    return ProviderStreamOutcome::ProviderError(failure);
                }
                unreachable!("error_settle_deadline is only armed while pending_error is Some");
            }
            item = provider_stream.next() => item,
        };

        if let Some(failure) = pending_error.take() {
            return match next_item {
                Err(_) => ProviderStreamOutcome::ProviderError(failure),
                Ok(None) => ProviderStreamOutcome::ProviderError(ProviderFailure {
                    kind: ProviderErrorKind::Protocol,
                    message: "provider@1 stream closed normally after Error event; expected structured transport failure"
                        .to_string(),
                    status: None,
                    provider_code: None,
                    retry_after_ms: None,
                    partial: failure.partial,
                    withdrawn_chars: failure.withdrawn_chars,
                    answer_text_exposed: failure.answer_text_exposed,
                    from_error_event: false,
                }),
                Ok(Some(_)) => ProviderStreamOutcome::ProviderError(ProviderFailure {
                    kind: ProviderErrorKind::Protocol,
                    message: "provider@1 stream emitted another event after Error event"
                        .to_string(),
                    status: None,
                    provider_code: None,
                    retry_after_ms: None,
                    partial: failure.partial,
                    withdrawn_chars: failure.withdrawn_chars,
                    answer_text_exposed: failure.answer_text_exposed,
                    from_error_event: false,
                }),
            };
        }

        if let Some(outcome) = handle_provider_stream_item(
            next_item,
            params.turn,
            &mut acc,
            clock,
            state,
            &mut usage_recorded,
        )
        .await
        {
            match outcome {
                ProviderStreamOutcome::ProviderError(failure) if failure.from_error_event => {
                    pending_error = Some(failure);
                    error_settle_deadline =
                        Some(tokio::time::Instant::now() + TRANSPORT_SETTLE_TIMEOUT);
                }
                ProviderStreamOutcome::Done(message) => {
                    // Usage is already recorded. Do not commit the assistant or dispatch
                    // its tools until the transport confirms this was the last event.
                    let withdrawn_chars = acc.streamed_text_chars();
                    let reason = tokio::select! {
                        biased;
                        _ = state.budget.cancelled() => {
                            return ProviderStreamOutcome::Cancelled {
                                partial: acc.snapshot(StopReason::Aborted, clock),
                                withdrawn_chars,
                            };
                        }
                        _ = state.budget.wait_wall_deadline() => {
                            return ProviderStreamOutcome::WallTimeExceeded { withdrawn_chars };
                        }
                        tail = tokio::time::timeout(TRANSPORT_SETTLE_TIMEOUT, provider_stream.next()) => match tail {
                            Ok(Ok(None)) => return ProviderStreamOutcome::Done(message),
                            Ok(Ok(Some(_))) => "emitted another event after Done",
                            Ok(Err(_)) => "failed after Done",
                            Err(_) => "did not close after Done",
                        },
                    };
                    return ProviderStreamOutcome::ProviderError(ProviderFailure {
                        kind: ProviderErrorKind::Protocol,
                        message: format!("provider@1 stream {reason}"),
                        status: None,
                        provider_code: None,
                        retry_after_ms: None,
                        partial: acc.snapshot(StopReason::Error, clock),
                        withdrawn_chars,
                        answer_text_exposed: acc.has_exposed_answer_text(),
                        from_error_event: false,
                    });
                }
                other => {
                    drop(provider_stream);
                    return other;
                }
            }
        }
    }
}

async fn handle_provider_stream_item(
    item: corin::core::Result<Option<serde_json::Value>>,
    turn: u32,
    acc: &mut PartialAccumulator,
    clock: &dyn Clock,
    state: &mut RunState,
    usage_recorded: &mut bool,
) -> Option<ProviderStreamOutcome> {
    match item {
        Ok(Some(val)) => {
            let ev: AssistantMessageEvent = match serde_json::from_value(val) {
                Ok(e) => e,
                Err(err) => {
                    let partial = acc.snapshot(StopReason::Error, clock);
                    if !*usage_recorded {
                        add_partial_usage(state, &partial);
                        *usage_recorded = true;
                    }
                    return Some(ProviderStreamOutcome::ProviderError(ProviderFailure {
                        kind: ProviderErrorKind::Protocol,
                        message: format!(
                            "provider@1::stream emitted invalid AssistantMessageEvent: {err}"
                        ),
                        status: None,
                        provider_code: None,
                        retry_after_ms: None,
                        partial,
                        withdrawn_chars: acc.streamed_text_chars(),
                        answer_text_exposed: acc.has_exposed_answer_text(),
                        from_error_event: false,
                    }));
                }
            };
            acc.on_event(&ev);
            state
                .sink
                .emit(
                    AgentEvent::ModelEvent {
                        turn,
                        event: ev.clone(),
                    },
                    &state.budget,
                )
                .await;

            match ev {
                AssistantMessageEvent::Done { message, .. } => {
                    if !*usage_recorded {
                        record_turn_usage(state, &message.usage);
                        *usage_recorded = true;
                    }
                    Some(ProviderStreamOutcome::Done(message))
                }
                AssistantMessageEvent::Error {
                    error,
                    message,
                    status,
                    provider_code,
                    retry_after_ms,
                    partial,
                    ..
                } => {
                    let has_usage = partial.usage.prompt_tokens() > 0
                        || partial.usage.output > 0
                        || partial.usage.cost.is_some();
                    if !*usage_recorded && has_usage {
                        record_partial_turn_usage(state, &partial.usage);
                        *usage_recorded = true;
                    }
                    let effective_partial = if partial.content.is_empty() {
                        acc.snapshot(StopReason::Error, clock).or(Some(partial))
                    } else {
                        Some(partial)
                    };
                    Some(ProviderStreamOutcome::ProviderError(ProviderFailure {
                        kind: error,
                        message,
                        status,
                        provider_code,
                        retry_after_ms,
                        partial: effective_partial,
                        withdrawn_chars: acc.streamed_text_chars(),
                        answer_text_exposed: acc.has_exposed_answer_text(),
                        from_error_event: true,
                    }))
                }
                _ => None,
            }
        }
        Ok(None) => {
            let partial = acc.snapshot(StopReason::Error, clock);
            if !*usage_recorded {
                add_partial_usage(state, &partial);
                *usage_recorded = true;
            }
            Some(ProviderStreamOutcome::ProviderError(ProviderFailure {
                kind: ProviderErrorKind::Protocol,
                message: "provider@1 stream ended (EOF) without terminal Done/Error event"
                    .to_string(),
                status: None,
                provider_code: None,
                retry_after_ms: None,
                partial,
                withdrawn_chars: acc.streamed_text_chars(),
                answer_text_exposed: acc.has_exposed_answer_text(),
                from_error_event: false,
            }))
        }
        Err(err) => {
            let stop_reason = if state.budget.is_cancelled() {
                StopReason::Aborted
            } else {
                StopReason::Error
            };
            let withdrawn_chars = acc.streamed_text_chars();
            let answer_text_exposed = acc.has_exposed_answer_text();
            let partial = acc.snapshot(stop_reason, clock);
            if !*usage_recorded {
                add_partial_usage(state, &partial);
                *usage_recorded = true;
            }
            if state.budget.is_cancelled() {
                return Some(ProviderStreamOutcome::Cancelled {
                    partial,
                    withdrawn_chars,
                });
            }
            let classified = classify_provider_call_error(&err);
            Some(ProviderStreamOutcome::ProviderError(ProviderFailure {
                kind: classified.kind,
                message: classified.message,
                status: classified.status,
                provider_code: classified.provider_code,
                retry_after_ms: classified.retry_after_ms,
                partial,
                withdrawn_chars,
                answer_text_exposed,
                from_error_event: false,
            }))
        }
    }
}

/// Execute one full LLM turn: emit `TurnStarted`, project [`Context`] through [`ContextPolicy`],
/// stream `provider@1::stream` (with bounded uncommitted `ContextLengthExceeded` compaction
/// retries and immediate mid-stream steer wakeup), and route the finished message via
/// [`complete_turn`].
pub(crate) async fn run_one_turn(
    plan: &FrozenRunPlan,
    env: &mut ToolPhaseContext<'_>,
    state: &mut RunState,
) -> TurnDirective {
    let turn = state.budget.turns() + 1;
    let turn_started = tokio::time::Instant::now();
    state
        .sink
        .emit(AgentEvent::TurnStarted { turn }, &state.budget)
        .await;

    let ctx_env = TurnContextEnv {
        ctx: env.ctx,
        catalog: env.catalog,
        clock: env.clock,
        policies: env.policies,
    };

    let ephemeral_turn_hint = state.pending_ephemeral_turn_hint.take();
    state.last_turn_prompt_tokens = None;
    let (mut context, mut sent_bytes, mut ephemeral_projection, mut sent_heuristic_tokens) =
        match assemble_context(plan, &ctx_env, turn, state).await {
            ContextStep::Ready(mut prepared) => {
                state.reconcile_boundary_compaction_state(&prepared.decision);
                let mut is_ephemeral = prepared.decision.stage != CompactionStage::None
                    && prepared.new_checkpoint.is_none();
                let summarizer_degraded = prepared.summarizer_degraded();
                let heuristic_after = prepared.decision.heuristic_tokens_after;
                if let Some(cp) = prepared.new_checkpoint {
                    state.journal.stage_compaction_checkpoint(cp);
                    state.compaction_level = 0;
                }
                if prepared.decision.stage != CompactionStage::None {
                    if let Some(rewrite_turns) = state.cache_telemetry.note_prefix_rewrite(turn) {
                        state
                            .sink
                            .emit(
                                AgentEvent::CompactionThrash {
                                    turn,
                                    rewrite_turns,
                                },
                                &state.budget,
                            )
                            .await;
                    }
                    state
                        .sink
                        .emit(
                            AgentEvent::ContextCompacted {
                                turn,
                                stage: prepared.decision.stage,
                                cut_at: prepared.decision.cut_at,
                                tokens_before: prepared.decision.tokens_before,
                                tokens_after: prepared.decision.tokens_after,
                                compaction_level: prepared.decision.compaction_level,
                                summarizer_degraded,
                            },
                            &state.budget,
                        )
                        .await;
                }
                sanitize_context_for_recovery(
                    &mut prepared.context,
                    state.strip_images,
                    state.strip_reasoning,
                );
                if let Some(ref hint) = ephemeral_turn_hint {
                    attach_ephemeral_turn_hint(&mut prepared.context, hint);
                    is_ephemeral = true;
                }
                if state.budget.in_wall_time_finalize_window() {
                    if let Some(notice) = state.budget.next_finalize_notice_if_critical() {
                        attach_ephemeral_turn_hint(&mut prepared.context, &notice);
                        is_ephemeral = true;
                    }
                    // Keep `prepared.context.tool_choice` frozen so the provider
                    // prompt-cache prefix stays intact; any tool calls emitted by
                    // this already-approved turn still execute in `run_tool_phase`
                    // under the remaining wall-time deadline so finished writes/commits
                    // are never discarded.
                }
                let sz = context_byte_size(&prepared.context);
                (prepared.context, sz, is_ephemeral, heuristic_after)
            }
            ContextStep::Stop(directive) => return *directive,
        };

    let base_compaction_level = state.compaction_level;
    let mut overflow_attempt = 0u32;
    let mut transient_retry_attempt = 0u32;

    loop {
        let projected =
            elfin_ir::ToolExecutionScope::projected(state.journal.instance(), &context.messages)
                .with_read_fingerprints(state.journal.messages());
        let sent_auth_len = state.journal.messages().len();
        let sent_covered_until = state.journal.compaction().map_or(0, |cp| cp.covered_until);
        let sent_pruned_until = state.journal.compaction().map_or(0, |cp| cp.pruned_until);
        let sent_req_fp = *state.cached_request_fingerprint.get_or_insert_with(|| {
            context_request_fingerprint(
                plan.model_alias.as_deref(),
                state.journal.effective_system_prompt().as_deref(),
                &env.catalog.definitions,
                state.strip_images,
                state.strip_reasoning,
            )
        });
        let sent_prefix_fp = state.journal.messages_prefix_fingerprint();
        let request_sent_at = tokio::time::Instant::now();

        let outcome = call_provider_turn(
            env.ctx,
            TurnCallParams {
                session_id: &plan.session_id,
                coordinator: env.coordinator,
                model_alias: plan.model_alias.as_deref(),
                provider_options: &plan.provider_options,
                correlation_id: plan.correlation_id.as_deref(),
                turn,
            },
            &context,
            env.clock.as_ref(),
            state,
        )
        .await;

        match outcome {
            ProviderStreamOutcome::Cancelled {
                partial,
                withdrawn_chars,
            } => {
                emit_turn_withdrawn_if_needed(turn, "cancelled", withdrawn_chars, state).await;
                state
                    .journal
                    .append_turn_aborted_best_effort(
                        AbortReason::Cancelled.turn_aborted_label(),
                        env.clock.as_ref(),
                    )
                    .await;
                return TurnDirective::Cancelled { partial };
            }
            ProviderStreamOutcome::WallTimeExceeded { withdrawn_chars } => {
                emit_turn_withdrawn_if_needed(turn, "wall_time_exceeded", withdrawn_chars, state)
                    .await;
                state
                    .journal
                    .append_turn_aborted_best_effort(
                        AbortReason::WallTime.turn_aborted_label(),
                        env.clock.as_ref(),
                    )
                    .await;
                return TurnDirective::BudgetExceeded(BudgetExceededReason::WallTime);
            }
            ProviderStreamOutcome::Steered {
                withdrawn_chars,
                llm_called,
            } => {
                emit_turn_withdrawn_if_needed(turn, "steered", withdrawn_chars, state).await;
                return settle_steered_turn(
                    turn,
                    llm_called,
                    &plan.session_id,
                    env.coordinator,
                    env.clock.as_ref(),
                    state,
                )
                .await;
            }
            ProviderStreamOutcome::ProviderError(ProviderFailure {
                kind,
                message,
                status,
                provider_code,
                retry_after_ms,
                partial,
                withdrawn_chars,
                answer_text_exposed,
                ..
            }) => {
                // Recovery would start another request. Do not bypass admission
                // after a partial response consumed an unknown or exhausted budget.
                if state.budget.missing_metering() || !state.budget.has_remaining_cost_budget() {
                    if answer_text_exposed {
                        state
                            .journal
                            .persist_exposed_partial_answer_best_effort(partial.as_ref(), &message)
                            .await;
                    }
                    return TurnDirective::Failed {
                        error: EngineError::from_provider(kind, message),
                        partial,
                    };
                }
                let decision = classify_provider_error_recovery(
                    &RecoveryInput {
                        kind: &kind,
                        message: &message,
                        status,
                        provider_code: provider_code.as_deref(),
                        retry_after_ms,
                        partial: partial.as_ref(),
                        answer_text_exposed,
                        budget_aborted: state.budget.is_aborted(),
                        overflow_attempt,
                        transient_retry_attempt,
                        remaining_wall_ms: state.budget.remaining_wall_ms(),
                        strip_images: state.strip_images,
                        strip_reasoning: state.strip_reasoning,
                        has_reasoning_effort: plan.provider_options.reasoning_effort.is_some()
                            || state.model_reasoning,
                    },
                    &mut context,
                );
                match decision {
                    RecoveryDecision::RetryTransientMidStream {
                        next_attempt,
                        backoff,
                    } => {
                        state
                            .sink
                            .emit(
                                AgentEvent::TurnWithdrawn {
                                    turn,
                                    reason: "transient_stream_retry".to_string(),
                                    withdrawn_chars,
                                },
                                &state.budget,
                            )
                            .await;
                        match wait_mid_stream_retry_backoff(
                            backoff,
                            &plan.session_id,
                            env.coordinator,
                            &state.budget,
                        )
                        .await
                        {
                            RetryBackoffOutcome::Ready => {
                                transient_retry_attempt = next_attempt;
                                continue;
                            }
                            RetryBackoffOutcome::Cancelled => {
                                state
                                    .journal
                                    .append_turn_aborted_best_effort(
                                        AbortReason::Cancelled.turn_aborted_label(),
                                        env.clock.as_ref(),
                                    )
                                    .await;
                                return TurnDirective::Cancelled { partial };
                            }
                            RetryBackoffOutcome::WallTimeExceeded => {
                                state
                                    .journal
                                    .append_turn_aborted_best_effort(
                                        AbortReason::WallTime.turn_aborted_label(),
                                        env.clock.as_ref(),
                                    )
                                    .await;
                                return TurnDirective::BudgetExceeded(
                                    BudgetExceededReason::WallTime,
                                );
                            }
                            RetryBackoffOutcome::Steered => {
                                return settle_steered_turn(
                                    turn,
                                    true,
                                    &plan.session_id,
                                    env.coordinator,
                                    env.clock.as_ref(),
                                    state,
                                )
                                .await;
                            }
                        }
                    }
                    RecoveryDecision::RetryOverflow { next_attempt } => {
                        match retry_context_after_overflow(
                            plan,
                            &ctx_env,
                            turn,
                            base_compaction_level,
                            next_attempt,
                            sent_bytes,
                            state,
                        )
                        .await
                        {
                            ContextStep::Ready(Some((
                                prepared,
                                used_attempt,
                                next_level,
                                new_bytes,
                            ))) => {
                                state.reconcile_boundary_compaction_state(&prepared.decision);
                                overflow_attempt = used_attempt;
                                let summarizer_degraded = prepared.summarizer_degraded();
                                sent_heuristic_tokens = prepared.decision.heuristic_tokens_after;
                                ephemeral_projection = prepared.decision.stage
                                    != CompactionStage::None
                                    && prepared.new_checkpoint.is_none();
                                if let Some(cp) = prepared.new_checkpoint {
                                    state.journal.stage_compaction_checkpoint(cp);
                                }
                                state.compaction_level = next_level;
                                state
                                    .sink
                                    .emit(
                                        AgentEvent::ContextOverflowRetry {
                                            turn,
                                            attempt: overflow_attempt,
                                            compaction_level: prepared.decision.compaction_level,
                                        },
                                        &state.budget,
                                    )
                                    .await;
                                if prepared.decision.stage != CompactionStage::None {
                                    if let Some(rewrite_turns) =
                                        state.cache_telemetry.note_prefix_rewrite(turn)
                                    {
                                        state
                                            .sink
                                            .emit(
                                                AgentEvent::CompactionThrash {
                                                    turn,
                                                    rewrite_turns,
                                                },
                                                &state.budget,
                                            )
                                            .await;
                                    }
                                    state
                                        .sink
                                        .emit(
                                            AgentEvent::ContextCompacted {
                                                turn,
                                                stage: prepared.decision.stage,
                                                cut_at: prepared.decision.cut_at,
                                                tokens_before: prepared.decision.tokens_before,
                                                tokens_after: prepared.decision.tokens_after,
                                                compaction_level: prepared
                                                    .decision
                                                    .compaction_level,
                                                summarizer_degraded,
                                            },
                                            &state.budget,
                                        )
                                        .await;
                                }
                                let mut next_ctx = prepared.context;
                                if let Some(ref hint) = ephemeral_turn_hint {
                                    attach_ephemeral_turn_hint(&mut next_ctx, hint);
                                    ephemeral_projection = true;
                                }
                                sent_bytes = new_bytes;
                                context = next_ctx;
                                continue;
                            }
                            ContextStep::Ready(None) => {
                                return TurnDirective::Failed {
                                    error: EngineError::from_provider(
                                        ProviderErrorKind::ContextLengthExceeded,
                                        message,
                                    ),
                                    partial,
                                };
                            }
                            ContextStep::Stop(directive) => return *directive,
                        }
                    }
                    RecoveryDecision::StripImages { notice } => {
                        state.strip_images = true;
                        let _ = state.cache_telemetry.note_prefix_rewrite(turn);
                        // Invalidate pre-strip heuristic so UsageCheckpoint never pairs a stripped
                        // prompt measurement with an unstripped heuristic estimate.
                        sent_heuristic_tokens = 0;
                        state.compaction_level = 0;
                        state.usage_checkpoint = None;
                        state.cached_request_fingerprint = None;
                        state.journal.set_usage_checkpoint(None);
                        if let Some(key) = state.active_model_key.clone() {
                            let mut rec = state.journal.recovery().clone();
                            rec.mark_strip_images(key);
                            state.journal.set_recovery(rec);
                        }
                        if !state.journal.has_synthetic_notice(notice) {
                            let now_ms = env.clock.now_ms();
                            state
                                .journal
                                .stage_synthetic_user_text(notice.to_string(), now_ms);
                            context
                                .messages
                                .push(elfin_ir::Message::synthetic_user_text(notice, now_ms));
                        }
                        sent_bytes = context_byte_size(&context);
                        continue;
                    }
                    RecoveryDecision::StripReasoning => {
                        state.strip_reasoning = true;
                        let _ = state.cache_telemetry.note_prefix_rewrite(turn);
                        // Invalidate pre-strip heuristic so UsageCheckpoint never pairs a stripped
                        // prompt measurement with an unstripped heuristic estimate.
                        sent_heuristic_tokens = 0;
                        state.compaction_level = 0;
                        state.usage_checkpoint = None;
                        state.cached_request_fingerprint = None;
                        state.journal.set_usage_checkpoint(None);
                        if let Some(key) = state.active_model_key.clone() {
                            let mut rec = state.journal.recovery().clone();
                            rec.mark_strip_reasoning(key);
                            state.journal.set_recovery(rec);
                        }
                        sent_bytes = context_byte_size(&context);
                        continue;
                    }
                    RecoveryDecision::Fail => {
                        if answer_text_exposed {
                            state
                                .journal
                                .persist_exposed_partial_answer_best_effort(
                                    partial.as_ref(),
                                    &message,
                                )
                                .await;
                        }
                        return TurnDirective::Failed {
                            error: EngineError::from_provider(kind, message),
                            partial,
                        };
                    }
                }
            }
            ProviderStreamOutcome::Done(assistant_msg) => {
                if state.budget.missing_metering() {
                    return TurnDirective::Failed {
                        error: EngineError::protocol(
                            "USD budget requires complete provider usage and cost",
                        ),
                        partial: Some(assistant_msg),
                    };
                }
                // A strict increase in delivered pages is observable progress.
                // Replayed or pruned pages do not reset repetition detection.
                let previous = &env.cfg.scope.visible;
                if projected.visible.len() > previous.len()
                    && previous.is_subset(&projected.visible)
                {
                    env.cfg.repeat_window_start = sent_auth_len;
                }
                env.cfg.scope = std::sync::Arc::new(projected);
                let prompt_toks = assistant_msg.usage.prompt_tokens();
                state.last_turn_prompt_tokens =
                    usize::try_from(prompt_toks).ok().filter(|&n| n > 0);
                if let Some(miss) = state.cache_telemetry.observe_response(
                    prompt_toks,
                    assistant_msg.usage.cache_read,
                    request_sent_at,
                ) {
                    state
                        .sink
                        .emit(
                            AgentEvent::PromptCacheMiss {
                                turn,
                                cause: miss.cause,
                                missed_tokens: miss.missed_tokens,
                                prompt_tokens: miss.prompt_tokens,
                                previous_prompt_tokens: miss.previous_prompt_tokens,
                                cache_read_tokens: miss.cache_read_tokens,
                            },
                            &state.budget,
                        )
                        .await;
                }
                if prompt_toks > 0 && !ephemeral_projection {
                    let uc = UsageCheckpoint {
                        measured_prompt_tokens: usize::try_from(prompt_toks).unwrap_or(usize::MAX),
                        heuristic_prompt_tokens: sent_heuristic_tokens,
                        authoritative_len: sent_auth_len,
                        covered_until: sent_covered_until,
                        pruned_until: sent_pruned_until,
                        compaction_level: state.compaction_level,
                        request_fingerprint: sent_req_fp,
                        prefix_fingerprint: sent_prefix_fp,
                        overlay_fingerprint: state.active_overlay_fingerprint.clone(),
                    };
                    state.journal.set_usage_checkpoint(Some(uc.clone()));
                    state.usage_checkpoint = Some(uc);
                }
                // `compaction_level` is a per-turn overflow-retry escalation; reset once a turn
                // completes so a single ephemeral `OverflowShrink` never pins later turns in
                // forced compaction / 512B truncation mode.
                state.compaction_level = 0;
                state
                    .budget
                    .record_turn_duration_ms(turn_started.elapsed().as_millis() as u64);
                state.budget.record_turn_completed();
                return complete_turn(env, turn, assistant_msg, state).await;
            }
        }
    }
}

/// Execute the post-`Done` routing decision for a finished turn, delegating tool execution and
/// truncated-tool recovery to [`crate::run::tool_phase`].
async fn complete_turn(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    mut msg: AssistantMessage,
    state: &mut RunState,
) -> TurnDirective {
    let (complete_calls, incomplete_names) = canonicalize_and_extract_tool_calls_with_used(
        state.journal.used_tool_call_ids(),
        turn,
        &mut msg,
    );
    let shape = classify_turn_output_shape(&msg, &complete_calls, &incomplete_names);

    match route_done_message(msg.stop_reason, shape) {
        RouteAction::ProtocolError(text) => TurnDirective::Failed {
            error: EngineError::from_provider(ProviderErrorKind::Protocol, text),
            partial: Some(msg),
        },
        RouteAction::CompleteStrippingAllTools => {
            state.consecutive_thinking_truncations = 0;
            strip_all_tool_calls(&mut msg);
            match persist_assistant_if_non_empty(&mut state.journal, &msg, &state.budget).await {
                Ok(()) => TurnDirective::Complete {
                    stop_reason: msg.stop_reason,
                    final_message: msg,
                },
                Err(error) => {
                    state
                        .settle_journal_error(error, Some(msg), env.clock.as_ref())
                        .await
                }
            }
        }
        RouteAction::CompleteDirect | RouteAction::CompleteWithSteerCheckpoint => {
            state.consecutive_thinking_truncations = 0;
            match persist_assistant_if_non_empty(&mut state.journal, &msg, &state.budget).await {
                Ok(()) => TurnDirective::Complete {
                    stop_reason: msg.stop_reason,
                    final_message: msg,
                },
                Err(error) => {
                    state
                        .settle_journal_error(error, Some(msg), env.clock.as_ref())
                        .await
                }
            }
        }
        RouteAction::RecoverTruncatedThinking => {
            if state.budget.can_continue_turn()
                && state.consecutive_thinking_truncations < MAX_THINKING_TRUNCATION_RECOVERIES
            {
                state.consecutive_thinking_truncations += 1;
                let withdrawn_chars: usize = msg
                    .content
                    .iter()
                    .map(|b| match b {
                        elfin_ir::ContentBlock::Thinking { thinking, .. } => thinking.len(),
                        elfin_ir::ContentBlock::Text { text, .. } => text.len(),
                        _ => 0,
                    })
                    .sum();
                emit_turn_withdrawn_if_needed(turn, "thinking_truncated", withdrawn_chars, state)
                    .await;
                state.pending_ephemeral_turn_hint =
                    Some(THINKING_TRUNCATED_RECOVERY_HINT.to_string());
                return TurnDirective::Continue;
            }
            state.consecutive_thinking_truncations = 0;
            match persist_assistant_if_non_empty(&mut state.journal, &msg, &state.budget).await {
                Ok(()) => TurnDirective::Complete {
                    stop_reason: msg.stop_reason,
                    final_message: msg,
                },
                Err(error) => {
                    state
                        .settle_journal_error(error, Some(msg), env.clock.as_ref())
                        .await
                }
            }
        }
        RouteAction::RecoverTruncatedTools => {
            state.consecutive_thinking_truncations = 0;
            recover_truncated_tools(env, turn, msg, &complete_calls, &incomplete_names, state).await
        }
        RouteAction::ExecuteTools => {
            state.consecutive_thinking_truncations = 0;
            run_tool_phase(env, turn, msg, complete_calls, state).await
        }
    }
}

async fn persist_assistant_if_non_empty(
    journal: &mut crate::run::journal::SessionJournal,
    msg: &AssistantMessage,
    budget: &crate::budget::BudgetGuard,
) -> crate::error::EngineResult<()> {
    if !msg.content.is_empty() {
        journal
            .commit_and_persist_assistant(msg.clone(), budget)
            .await
    } else {
        journal.flush_delta(budget).await
    }
}
