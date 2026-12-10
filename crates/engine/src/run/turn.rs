//! Single-turn `provider@1::stream` invocation, streaming `PartialAccumulator`, correlation
//! scoping, and post-turn `RouteAction` execution (ADR 0002 §3 `turn.rs`).

use crate::error::classify_provider_call_error;
use crate::error::EngineError;
use crate::policy::context::{
    context_byte_size, sanitize_context_for_recovery, ContextView, PreparedContext,
};
use crate::policy::UsageCheckpoint;
use crate::run::budget::AbortReason;
use crate::run::recovery::{
    classify_provider_error_recovery, settle_overflow_retry, RecoveryDecision, RecoveryInput,
};
use crate::run::route::{
    canonicalize_and_extract_tool_calls, classify_tool_call_shape, route_done_message,
    strip_all_tool_calls, RouteAction,
};
use crate::run::settle::TurnDirective;
use crate::run::state::{run_with_correlation, FrozenRunPlan, RunState};
use crate::run::tool_phase::{recover_truncated_tools, run_tool_phase, ToolPhaseContext};
use crate::session::{Clock, SessionRunGuard};
use corin::core::{CallOptions, Ctx};
use elfin_contracts::ProviderContractClient;
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, AgentEvent, Api, AssistantMessage,
    AssistantMessageEvent, BudgetExceededReason, CompactionStage, ContentBlock, Context, ModelRef,
    ProviderCallRequest, ProviderErrorKind, StopReason, ToolChoice, Usage, WireStreamOptions,
};

const MAX_ACCUMULATOR_BLOCKS: usize = 1024;
/// Bounded grace window to observe the trailing transport-level `Err` frame after a provider
/// already emitted a terminal `AssistantMessageEvent::Error`. Prevents a broken/stalled provider
/// from hanging the run indefinitely when neither caller cancel nor wall deadline is configured.
const ERROR_TRANSPORT_SETTLE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Best-effort query of `provider@1::list_models` to resolve the active model's
/// `(context_window, max_output_tokens)` so context compaction scales with the model's real window.
pub(crate) async fn prepare_run_resources(
    ctx: &Ctx,
    plan: &FrozenRunPlan,
    state: &mut RunState,
) -> std::result::Result<crate::tools::FrozenToolCatalog, Box<crate::run::settle::Settlement>> {
    let catalog_res = tokio::select! {
        biased;
        _ = state.budget.cancelled() => {
            return Err(Box::new(crate::run::settle::Settlement::cancelled(None, None)));
        }
        _ = state.budget.wait_wall_deadline() => {
            return Err(Box::new(crate::run::settle::Settlement::budget_exceeded(
                BudgetExceededReason::WallTime,
                None,
            )));
        }
        res = run_with_correlation(
            plan.correlation_id.as_deref(),
            crate::tools::snapshot_tool_catalog(
                ctx,
                state.budget.cancel_token(),
                plan.read_only_mode,
            ),
        ) => res,
    };
    let catalog = catalog_res
        .map_err(|err| Box::new(crate::run::settle::Settlement::failed(err, None, None)))?;
    let (ctx_win, max_out) = resolve_model_context_limits(
        ctx,
        plan.model_alias.as_deref(),
        plan.correlation_id.as_deref(),
        &state.budget,
    )
    .await;
    state.model_context_window = ctx_win;
    state.model_max_output_tokens = max_out;
    Ok(catalog)
}

async fn resolve_model_context_limits(
    ctx: &Ctx,
    model_alias: Option<&str>,
    correlation_id: Option<&str>,
    budget: &crate::run::budget::BudgetGuard,
) -> (Option<u32>, Option<u32>) {
    if budget.is_aborted() {
        return (None, None);
    }
    let mut call_opts = CallOptions::new().with_cancel(budget.cancel_token().clone());
    if let Some(cid) = correlation_id {
        call_opts = call_opts.with_correlation_id(cid);
    }
    let client = ProviderContractClient::new(ctx).with_options(call_opts);
    let models = tokio::select! {
        biased;
        _ = budget.cancelled() => return (None, None),
        _ = budget.wait_wall_deadline() => return (None, None),
        res = client.list_models() => match res {
            Ok(v) => v,
            Err(_) => return (None, None),
        },
    };
    let matched = match model_alias {
        Some(alias) => models.iter().find(|m| m.alias == alias),
        None if models.len() == 1 => models.first(),
        None => None,
    };
    match matched {
        Some(m) if m.context_window > 0 => (
            Some(m.context_window),
            (m.max_tokens > 0).then_some(m.max_tokens),
        ),
        _ => (None, None),
    }
}

pub(crate) struct ProviderFailure {
    kind: ProviderErrorKind,
    message: String,
    status: Option<u16>,
    provider_code: Option<String>,
    partial: Option<AssistantMessage>,
    from_error_event: bool,
}

pub(crate) enum ProviderStreamOutcome {
    Done(AssistantMessage),
    ProviderError(ProviderFailure),
    Cancelled { partial: Option<AssistantMessage> },
    WallTimeExceeded,
}

pub(crate) struct TurnCallParams<'a> {
    pub(crate) model_alias: Option<&'a str>,
    pub(crate) provider_options: &'a WireStreamOptions,
    pub(crate) correlation_id: Option<&'a str>,
    pub(crate) turn: u32,
}

/// Lightweight streaming accumulator preserving generated text/thinking/tool deltas across
/// engine-initiated cancellation, wall-time expiration, or premature wire-stream EOF.
#[derive(Default)]
struct PartialAccumulator {
    base: Option<AssistantMessage>,
    blocks: Vec<Option<ContentBlock>>,
    saw_block_events: bool,
}

impl PartialAccumulator {
    fn on_event(&mut self, ev: &AssistantMessageEvent) {
        match ev {
            AssistantMessageEvent::Start { partial } => {
                self.base = Some(partial.clone());
            }
            AssistantMessageEvent::Error { partial, .. } => {
                self.base = Some(partial.clone());
                self.blocks.clear();
                self.saw_block_events = false;
            }
            AssistantMessageEvent::TextStart { content_index } => {
                self.on_text_start(*content_index);
            }
            AssistantMessageEvent::TextDelta {
                content_index,
                delta,
            } => {
                self.on_text_delta(*content_index, delta);
            }
            AssistantMessageEvent::TextEnd {
                content_index,
                content,
            } => {
                self.on_text_end(*content_index, content);
            }
            AssistantMessageEvent::ThinkingStart { content_index } => {
                self.on_thinking_start(*content_index);
            }
            AssistantMessageEvent::ThinkingDelta {
                content_index,
                delta,
            } => {
                self.on_thinking_delta(*content_index, delta);
            }
            AssistantMessageEvent::ThinkingEnd {
                content_index,
                content,
                signature,
            } => {
                self.on_thinking_end(*content_index, content, signature.as_ref());
            }
            AssistantMessageEvent::ToolCallStart {
                content_index,
                id,
                name,
            } => {
                self.on_tool_call_start(*content_index, id, name);
            }
            AssistantMessageEvent::ToolCallDelta {
                content_index,
                delta,
                partial_arguments,
            } => {
                self.on_tool_call_delta(*content_index, delta, partial_arguments.as_ref());
            }
            AssistantMessageEvent::ToolCallEnd {
                content_index,
                id,
                name,
                arguments,
                raw_arguments,
                parse_error,
            } => {
                self.on_tool_call_end(
                    *content_index,
                    id,
                    name,
                    arguments,
                    raw_arguments,
                    parse_error.as_ref(),
                );
            }
            AssistantMessageEvent::Done { .. } => {}
        }
    }

    fn on_text_start(&mut self, idx: usize) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            if slot.is_none() {
                *slot = Some(ContentBlock::Text {
                    text: String::new(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                });
            }
        }
    }

    fn on_text_delta(&mut self, idx: usize, delta: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            match slot {
                Some(ContentBlock::Text { text, .. }) => text.push_str(delta),
                _ => {
                    *slot = Some(ContentBlock::Text {
                        text: delta.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    });
                }
            }
        }
    }

    fn on_text_end(&mut self, idx: usize, content: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            match slot {
                Some(ContentBlock::Text { text, .. }) => *text = content.to_string(),
                _ => {
                    *slot = Some(ContentBlock::Text {
                        text: content.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    });
                }
            }
        }
    }

    fn on_thinking_start(&mut self, idx: usize) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            if slot.is_none() {
                *slot = Some(ContentBlock::Thinking {
                    thinking: String::new(),
                    signature: None,
                    item_id: None,
                });
            }
        }
    }

    fn on_thinking_delta(&mut self, idx: usize, delta: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            match slot {
                Some(ContentBlock::Thinking { thinking, .. }) => thinking.push_str(delta),
                _ => {
                    *slot = Some(ContentBlock::Thinking {
                        thinking: delta.to_string(),
                        signature: None,
                        item_id: None,
                    });
                }
            }
        }
    }

    fn on_thinking_end(&mut self, idx: usize, content: &str, signature: Option<&String>) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            *slot = Some(ContentBlock::Thinking {
                thinking: content.to_string(),
                signature: signature.cloned(),
                item_id: None,
            });
        }
    }

    fn on_tool_call_start(&mut self, idx: usize, id: &str, name: &str) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            *slot = Some(ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: serde_json::Value::Null,
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: true,
            });
        }
    }

    fn on_tool_call_delta(
        &mut self,
        idx: usize,
        delta: &str,
        partial_arguments: Option<&serde_json::Value>,
    ) {
        self.saw_block_events = true;
        if let Some(Some(ContentBlock::ToolCall {
            arguments,
            raw_arguments,
            ..
        })) = self.slot_mut(idx)
        {
            raw_arguments.push_str(delta);
            if let Some(pa) = partial_arguments {
                *arguments = pa.clone();
            }
        }
    }

    fn on_tool_call_end(
        &mut self,
        idx: usize,
        id: &str,
        name: &str,
        arguments: &serde_json::Value,
        raw_arguments: &str,
        parse_error: Option<&String>,
    ) {
        self.saw_block_events = true;
        if let Some(slot) = self.slot_mut(idx) {
            *slot = Some(ContentBlock::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: arguments.clone(),
                raw_arguments: raw_arguments.to_string(),
                parse_error: parse_error.cloned(),
                incomplete: false,
            });
        }
    }

    fn slot_mut(&mut self, index: usize) -> Option<&mut Option<ContentBlock>> {
        if index >= MAX_ACCUMULATOR_BLOCKS {
            return None;
        }
        if index >= self.blocks.len() {
            self.blocks.resize(index + 1, None);
        }
        self.blocks.get_mut(index)
    }

    fn snapshot(&self, stop_reason: StopReason, clock: &dyn Clock) -> Option<AssistantMessage> {
        if !self.saw_block_events {
            return self.base.clone().map(|mut msg| {
                msg.stop_reason = stop_reason;
                msg
            });
        }
        let content: Vec<ContentBlock> = self.blocks.iter().flatten().cloned().collect();
        let mut msg = self.base.clone().unwrap_or_else(|| AssistantMessage {
            content: Vec::new(),
            api: Api::OpenAiCompletions,
            provider: String::new(),
            model: String::new(),
            usage: Usage::default(),
            stop_reason,
            error_message: None,
            response_id: None,
            timestamp: clock.now_ms(),
        });
        if !content.is_empty() {
            msg.content = content;
        }
        msg.stop_reason = stop_reason;
        Some(msg)
    }
}

fn open_provider_stream(
    ctx: &Ctx,
    params: &TurnCallParams<'_>,
    context: &Context,
    state: &RunState,
) -> std::result::Result<corin::core::AsyncStream, Box<ProviderStreamOutcome>> {
    if state.budget.is_cancelled() {
        return Err(Box::new(ProviderStreamOutcome::Cancelled { partial: None }));
    }
    if state.budget.is_wall_time_expired() {
        return Err(Box::new(ProviderStreamOutcome::WallTimeExceeded));
    }
    let mut effective_options = params.provider_options.clone();
    if state.strip_reasoning && effective_options.reasoning_effort.is_some() {
        effective_options.reasoning_effort = None;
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
            return Box::new(ProviderStreamOutcome::Cancelled { partial: None });
        }
        if state.budget.is_wall_time_expired() {
            return Box::new(ProviderStreamOutcome::WallTimeExceeded);
        }
        let (kind, msg, status, provider_code) = classify_provider_call_error(&err);
        Box::new(ProviderStreamOutcome::ProviderError(ProviderFailure {
            kind,
            message: msg,
            status,
            provider_code,
            partial: None,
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
    let mut provider_stream = match open_provider_stream(ctx, &params, context, state) {
        Ok(stream) => stream,
        Err(outcome) => return *outcome,
    };

    let mut acc = PartialAccumulator::default();
    let mut pending_error: Option<ProviderFailure> = None;
    let mut error_settle_deadline: Option<tokio::time::Instant> = None;
    let mut usage_recorded = false;

    loop {
        let next_item = tokio::select! {
            biased;
            _ = state.budget.cancelled() => {
                drop(provider_stream);
                if let Some(failure) = pending_error.take() {
                    return ProviderStreamOutcome::ProviderError(failure);
                }
                let partial = acc.snapshot(StopReason::Aborted, clock);
                if !usage_recorded {
                    add_partial_usage(state, &partial);
                }
                return ProviderStreamOutcome::Cancelled { partial };
            }
            _ = state.budget.wait_wall_deadline() => {
                drop(provider_stream);
                if let Some(failure) = pending_error.take() {
                    return ProviderStreamOutcome::ProviderError(failure);
                }
                let partial = acc.snapshot(StopReason::Aborted, clock);
                if !usage_recorded {
                    add_partial_usage(state, &partial);
                }
                return ProviderStreamOutcome::WallTimeExceeded;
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
                    partial: failure.partial,
                    from_error_event: false,
                }),
                Ok(Some(_)) => ProviderStreamOutcome::ProviderError(ProviderFailure {
                    kind: ProviderErrorKind::Protocol,
                    message: "provider@1 stream emitted another event after Error event"
                        .to_string(),
                    status: None,
                    provider_code: None,
                    partial: failure.partial,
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
                        Some(tokio::time::Instant::now() + ERROR_TRANSPORT_SETTLE_TIMEOUT);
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
                        partial,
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
                    partial,
                    ..
                } => {
                    if !*usage_recorded {
                        record_turn_usage(state, &partial.usage);
                        *usage_recorded = true;
                    }
                    Some(ProviderStreamOutcome::ProviderError(ProviderFailure {
                        kind: error,
                        message,
                        status,
                        provider_code,
                        partial: Some(partial),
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
                partial,
                from_error_event: false,
            }))
        }
        Err(err) => {
            let stop_reason = if state.budget.is_cancelled() {
                StopReason::Aborted
            } else {
                StopReason::Error
            };
            let partial = acc.snapshot(stop_reason, clock);
            if !*usage_recorded {
                add_partial_usage(state, &partial);
                *usage_recorded = true;
            }
            if state.budget.is_cancelled() {
                return Some(ProviderStreamOutcome::Cancelled { partial });
            }
            let (kind, msg, status, provider_code) = classify_provider_call_error(&err);
            Some(ProviderStreamOutcome::ProviderError(ProviderFailure {
                kind,
                message: msg,
                status,
                provider_code,
                partial,
                from_error_event: false,
            }))
        }
    }
}

/// Execute one full LLM turn: emit `TurnStarted`, project [`Context`] through [`ContextPolicy`],
/// stream `provider@1::stream` (with bounded uncommitted `ContextLengthExceeded` compaction
/// retries), and route the finished message via [`complete_turn`].
pub(crate) async fn run_one_turn(
    plan: &FrozenRunPlan,
    env: &ToolPhaseContext<'_>,
    guard: &mut SessionRunGuard,
    state: &mut RunState,
) -> TurnDirective {
    let turn = state.budget.turns() + 1;
    state
        .sink
        .emit(AgentEvent::TurnStarted { turn }, &state.budget)
        .await;

    let (mut context, mut sent_bytes) = match assemble_context(plan, env, turn, state).await {
        ContextStep::Ready(mut prepared) => {
            if let Some(cp) = prepared.new_checkpoint {
                state.journal.stage_compaction_checkpoint(cp);
            }
            if prepared.decision.stage != CompactionStage::None {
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
            let sz = context_byte_size(&prepared.context);
            (prepared.context, sz)
        }
        ContextStep::Stop(directive) => return *directive,
    };

    let base_compaction_level = state.compaction_level;
    let mut overflow_attempt = 0u32;

    loop {
        let sent_auth_len = state.journal.messages().len();
        let sent_covered_until = state.journal.compaction().map_or(0, |cp| cp.covered_until);
        let sent_pruned_until = state.journal.compaction().map_or(0, |cp| cp.pruned_until);
        let sent_req_fp = context_request_fingerprint(
            plan.model_alias.as_deref(),
            state.journal.effective_system_prompt().as_deref(),
            &env.catalog.definitions,
            state.strip_images,
            state.strip_reasoning,
        );
        let sent_prefix_fp = messages_prefix_fingerprint(state.journal.messages());

        let outcome = call_provider_turn(
            env.ctx,
            TurnCallParams {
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
            ProviderStreamOutcome::Cancelled { partial } => {
                state
                    .journal
                    .append_turn_aborted_best_effort(
                        AbortReason::Cancelled.turn_aborted_label(),
                        env.clock.as_ref(),
                    )
                    .await;
                return TurnDirective::Cancelled { partial };
            }
            ProviderStreamOutcome::WallTimeExceeded => {
                state
                    .journal
                    .append_turn_aborted_best_effort(
                        AbortReason::WallTime.turn_aborted_label(),
                        env.clock.as_ref(),
                    )
                    .await;
                return TurnDirective::BudgetExceeded(BudgetExceededReason::WallTime);
            }
            ProviderStreamOutcome::ProviderError(ProviderFailure {
                kind,
                message,
                status,
                provider_code,
                partial,
                ..
            }) => {
                let decision = classify_provider_error_recovery(
                    &RecoveryInput {
                        kind: &kind,
                        message: &message,
                        status,
                        provider_code: provider_code.as_deref(),
                        partial: partial.as_ref(),
                        budget_aborted: state.budget.is_aborted(),
                        overflow_attempt,
                        strip_images: state.strip_images,
                        strip_reasoning: state.strip_reasoning,
                        has_reasoning_effort: plan.provider_options.reasoning_effort.is_some(),
                    },
                    &mut context,
                );
                match decision {
                    RecoveryDecision::RetryOverflow { next_attempt } => {
                        overflow_attempt = next_attempt;
                        match retry_context_after_overflow(
                            plan,
                            env,
                            turn,
                            base_compaction_level,
                            overflow_attempt,
                            sent_bytes,
                            state,
                        )
                        .await
                        {
                            ContextStep::Ready(Some((prepared, next_level, new_bytes))) => {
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
                                            },
                                            &state.budget,
                                        )
                                        .await;
                                }
                                sent_bytes = new_bytes;
                                context = prepared.context;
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
                        state.usage_checkpoint = None;
                        state.journal.set_usage_checkpoint(None);
                        let now_ms = env.clock.now_ms();
                        state
                            .journal
                            .stage_synthetic_user_text(notice.to_string(), now_ms);
                        context
                            .messages
                            .push(elfin_ir::Message::synthetic_user_text(notice, now_ms));
                        sent_bytes = context_byte_size(&context);
                        continue;
                    }
                    RecoveryDecision::StripReasoning => {
                        state.strip_reasoning = true;
                        state.usage_checkpoint = None;
                        state.journal.set_usage_checkpoint(None);
                        sent_bytes = context_byte_size(&context);
                        continue;
                    }
                    RecoveryDecision::Fail => {
                        return TurnDirective::Failed {
                            error: EngineError::from_provider(kind, message),
                            partial,
                        };
                    }
                }
            }
            ProviderStreamOutcome::Done(assistant_msg) => {
                let prompt_toks = assistant_msg.usage.prompt_tokens();
                if prompt_toks > 0 && !state.strip_images && !state.strip_reasoning {
                    let uc = UsageCheckpoint {
                        measured_prompt_tokens: usize::try_from(prompt_toks).unwrap_or(usize::MAX),
                        authoritative_len: sent_auth_len,
                        covered_until: sent_covered_until,
                        pruned_until: sent_pruned_until,
                        compaction_level: state.compaction_level,
                        request_fingerprint: sent_req_fp,
                        prefix_fingerprint: sent_prefix_fp,
                    };
                    state.journal.set_usage_checkpoint(Some(uc.clone()));
                    state.usage_checkpoint = Some(uc);
                }
                state.budget.record_turn_completed();
                return complete_turn(env, guard, turn, assistant_msg, state).await;
            }
        }
    }
}

fn effective_tool_choice(plan: &FrozenRunPlan, completed_turns: u32) -> Option<ToolChoice> {
    match &plan.tool_choice {
        Some(ToolChoice::Required | ToolChoice::Tool { .. }) if completed_turns > 0 => {
            Some(ToolChoice::Auto)
        }
        other => other.clone(),
    }
}

enum ContextStep<T> {
    Ready(T),
    Stop(Box<TurnDirective>),
}

/// Project authoritative history through [`ContextPolicy`] (normal or overflow retry), raced
/// against run cancellation and wall-clock deadline so custom async summarizers never hang abort.
async fn project_context_step(
    plan: &FrozenRunPlan,
    env: &ToolPhaseContext<'_>,
    turn: u32,
    compaction_level: u32,
    overflow_attempt: Option<u32>,
    state: &mut RunState,
) -> ContextStep<Option<PreparedContext>> {
    let tool_choice = effective_tool_choice(plan, state.budget.turns());
    let sys = state.journal.effective_system_prompt();
    let cancel = state.budget.child_cancel();
    let view = ContextView {
        session_id: &plan.session_id,
        run_id: &plan.run_id,
        turn,
        model_alias: plan.model_alias.as_deref(),
        model_context_window: state.model_context_window,
        model_max_output_tokens: state.model_max_output_tokens,
        system_prompt: sys.as_deref(),
        messages: state.journal.messages(),
        compaction_checkpoint: state.journal.compaction(),
        tools: &env.catalog.definitions,
        tool_choice: tool_choice.as_ref(),
        compaction_level,
        usage_checkpoint: state.usage_checkpoint.as_ref(),
        ctx: env.ctx,
        cancel: &cancel,
    };
    let fut: corin::core::BoxFuture<crate::error::EngineResult<Option<PreparedContext>>> =
        match overflow_attempt {
            None => {
                let inner = env.policies.context.prepare_context(view);
                Box::pin(async move { inner.await.map(Some) })
            }
            Some(attempt) => env.policies.context.on_context_overflow(view, attempt),
        };
    let res = tokio::select! {
        biased;
        _ = state.budget.cancelled() => {
            cancel.cancel();
            state
                .journal
                .append_turn_aborted_best_effort(
                    AbortReason::Cancelled.turn_aborted_label(),
                    env.clock.as_ref(),
                )
                .await;
            return ContextStep::Stop(Box::new(TurnDirective::Cancelled { partial: None }));
        }
        _ = state.budget.wait_wall_deadline() => {
            cancel.cancel();
            state
                .journal
                .append_turn_aborted_best_effort(
                    AbortReason::WallTime.turn_aborted_label(),
                    env.clock.as_ref(),
                )
                .await;
            return ContextStep::Stop(Box::new(TurnDirective::BudgetExceeded(
                BudgetExceededReason::WallTime,
            )));
        }
        out = fut => out,
    };
    match (overflow_attempt, res) {
        (None, Ok(Some(prepared))) => {
            if let Some(usage) = &prepared.summarizer_usage {
                record_turn_usage(state, usage);
                if !state.budget.has_remaining_cost_budget() {
                    return ContextStep::Stop(Box::new(TurnDirective::BudgetExceeded(
                        BudgetExceededReason::MaxCostUsd,
                    )));
                }
            }
            ContextStep::Ready(Some(prepared))
        }
        (None, Ok(None)) => ContextStep::Ready(None),
        (None, Err(error)) => ContextStep::Stop(Box::new(TurnDirective::Failed {
            error,
            partial: None,
        })),
        (Some(_), Ok(Some(prepared))) => {
            if let Some(usage) = &prepared.summarizer_usage {
                record_turn_usage(state, usage);
                if !state.budget.has_remaining_cost_budget() {
                    return ContextStep::Stop(Box::new(TurnDirective::BudgetExceeded(
                        BudgetExceededReason::MaxCostUsd,
                    )));
                }
            }
            ContextStep::Ready(Some(prepared))
        }
        (Some(_), Ok(None)) => ContextStep::Ready(None),
        (Some(_), Err(_)) => ContextStep::Ready(None),
    }
}

async fn assemble_context(
    plan: &FrozenRunPlan,
    env: &ToolPhaseContext<'_>,
    turn: u32,
    state: &mut RunState,
) -> ContextStep<PreparedContext> {
    let level = state.compaction_level;
    match project_context_step(plan, env, turn, level, None, state).await {
        ContextStep::Ready(Some(prepared)) => ContextStep::Ready(prepared),
        ContextStep::Ready(None) => ContextStep::Stop(Box::new(TurnDirective::Failed {
            error: EngineError::protocol("context policy returned empty context"),
            partial: None,
        })),
        ContextStep::Stop(d) => ContextStep::Stop(d),
    }
}

async fn retry_context_after_overflow(
    plan: &FrozenRunPlan,
    env: &ToolPhaseContext<'_>,
    turn: u32,
    base_compaction_level: u32,
    attempt: u32,
    prev_bytes: usize,
    state: &mut RunState,
) -> ContextStep<Option<(PreparedContext, u32, usize)>> {
    match project_context_step(plan, env, turn, base_compaction_level, Some(attempt), state).await {
        ContextStep::Ready(Some(mut prepared)) => {
            sanitize_context_for_recovery(
                &mut prepared.context,
                state.strip_images,
                state.strip_reasoning,
            );
            match settle_overflow_retry(base_compaction_level, attempt, prev_bytes, &prepared) {
                Some((next_level, new_bytes)) => {
                    ContextStep::Ready(Some((prepared, next_level, new_bytes)))
                }
                None => ContextStep::Ready(None),
            }
        }
        ContextStep::Ready(None) => ContextStep::Ready(None),
        ContextStep::Stop(d) => ContextStep::Stop(d),
    }
}

/// Execute the post-`Done` routing decision for a finished turn, delegating tool execution and
/// truncated-tool recovery to [`crate::run::tool_phase`].
async fn complete_turn(
    env: &ToolPhaseContext<'_>,
    guard: &mut SessionRunGuard,
    turn: u32,
    mut msg: AssistantMessage,
    state: &mut RunState,
) -> TurnDirective {
    let (complete_calls, incomplete_names) =
        canonicalize_and_extract_tool_calls(state.journal.messages(), turn, &mut msg);
    let shape = classify_tool_call_shape(&complete_calls, &incomplete_names);

    match route_done_message(msg.stop_reason, shape) {
        RouteAction::ProtocolError(text) => TurnDirective::Failed {
            error: EngineError::from_provider(ProviderErrorKind::Protocol, text),
            partial: Some(msg),
        },
        RouteAction::CompleteStrippingAllTools => {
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
        RouteAction::CompleteDirect => {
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
        RouteAction::CompleteWithSteerCheckpoint => {
            if let Err(error) =
                persist_assistant_if_non_empty(&mut state.journal, &msg, &state.budget).await
            {
                return state
                    .settle_journal_error(error, Some(msg), env.clock.as_ref())
                    .await;
            }
            if state.budget.can_continue_turn() {
                if let Some(steers) = env.coordinator.try_begin_closing_or_drain_steers(guard) {
                    return match state
                        .journal
                        .apply_steers(steers, env.clock.as_ref(), &state.budget)
                        .await
                    {
                        Ok(appended) => {
                            if !appended.is_empty() {
                                state
                                    .sink
                                    .emit(
                                        AgentEvent::SteerApplied {
                                            turn,
                                            messages: appended,
                                        },
                                        &state.budget,
                                    )
                                    .await;
                            }
                            TurnDirective::Continue
                        }
                        Err(error) => {
                            state
                                .settle_journal_error(error, None, env.clock.as_ref())
                                .await
                        }
                    };
                }
            }
            TurnDirective::Complete {
                stop_reason: StopReason::Stop,
                final_message: msg,
            }
        }
        RouteAction::RecoverTruncatedTools => {
            recover_truncated_tools(env, turn, msg, &complete_calls, &incomplete_names, state).await
        }
        RouteAction::ExecuteTools => run_tool_phase(env, turn, msg, complete_calls, state).await,
    }
}

async fn persist_assistant_if_non_empty(
    journal: &mut crate::run::journal::SessionJournal,
    msg: &AssistantMessage,
    budget: &crate::run::budget::BudgetGuard,
) -> crate::error::EngineResult<()> {
    if !msg.content.is_empty() {
        journal
            .commit_and_persist_assistant(msg.clone(), budget)
            .await
    } else {
        journal.flush_delta(budget).await
    }
}

fn record_turn_usage(state: &mut RunState, usage: &Usage) {
    state.cumulative_usage.saturating_add_assign(usage);
    state.budget.record_usage_cost(usage);
}

fn add_partial_usage(state: &mut RunState, partial: &Option<AssistantMessage>) {
    if let Some(p) = partial {
        record_turn_usage(state, &p.usage);
    }
}
