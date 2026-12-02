//! Single-turn `provider@1::stream` invocation, streaming `PartialAccumulator`, correlation
//! scoping, and post-turn `RouteAction` execution (ADR 0002 §3 `turn.rs`).

use crate::error::classify_provider_call_error;
use crate::error::EngineError;
use crate::policy::context::{context_byte_size, ContextView};
use crate::run::route::{
    canonicalize_and_extract_tool_calls, classify_tool_call_shape, route_done_message,
    strip_all_tool_calls, RouteAction,
};
use crate::run::settle::TurnDirective;
use crate::run::tool_phase::{recover_truncated_tools, run_tool_phase, ToolPhaseContext};
use crate::run::{FrozenRunPlan, RunState};
use crate::session::{Clock, SessionRunGuard};
use cordis::core::{scope_correlation, CallOptions, Ctx};
use cordis_agent_ir::{
    AgentEvent, Api, AssistantMessage, AssistantMessageEvent, BudgetExceededReason, ContentBlock,
    Context, ModelRef, ProviderCallRequest, ProviderErrorKind, StopReason, ToolChoice, Usage,
    WireStreamOptions,
};
use std::future::Future;
use std::sync::Arc;

pub const PROVIDER_SERVICE_KEY: &str = "provider@1";
const MAX_ACCUMULATOR_BLOCKS: usize = 1024;

pub(crate) enum ProviderStreamOutcome {
    Done(AssistantMessage),
    ProviderError {
        kind: ProviderErrorKind,
        message: String,
        partial: Option<AssistantMessage>,
    },
    Cancelled {
        partial: Option<AssistantMessage>,
    },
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
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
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
            AssistantMessageEvent::TextDelta {
                content_index,
                delta,
            } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    match slot {
                        Some(ContentBlock::Text { text, .. }) => text.push_str(delta),
                        _ => {
                            *slot = Some(ContentBlock::Text {
                                text: delta.clone(),
                                phase: None,
                                item_id: None,
                                is_refusal: false,
                            });
                        }
                    }
                }
            }
            AssistantMessageEvent::TextEnd {
                content_index,
                content,
            } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    match slot {
                        Some(ContentBlock::Text { text, .. }) => *text = content.clone(),
                        _ => {
                            *slot = Some(ContentBlock::Text {
                                text: content.clone(),
                                phase: None,
                                item_id: None,
                                is_refusal: false,
                            });
                        }
                    }
                }
            }
            AssistantMessageEvent::ThinkingStart { content_index } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    if slot.is_none() {
                        *slot = Some(ContentBlock::Thinking {
                            thinking: String::new(),
                            signature: None,
                            item_id: None,
                        });
                    }
                }
            }
            AssistantMessageEvent::ThinkingDelta {
                content_index,
                delta,
            } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    match slot {
                        Some(ContentBlock::Thinking { thinking, .. }) => thinking.push_str(delta),
                        _ => {
                            *slot = Some(ContentBlock::Thinking {
                                thinking: delta.clone(),
                                signature: None,
                                item_id: None,
                            });
                        }
                    }
                }
            }
            AssistantMessageEvent::ThinkingEnd {
                content_index,
                content,
                signature,
            } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    *slot = Some(ContentBlock::Thinking {
                        thinking: content.clone(),
                        signature: signature.clone(),
                        item_id: None,
                    });
                }
            }
            AssistantMessageEvent::ToolCallStart {
                content_index,
                id,
                name,
            } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    *slot = Some(ContentBlock::ToolCall {
                        id: id.clone(),
                        name: name.clone(),
                        arguments: serde_json::Value::Null,
                        raw_arguments: String::new(),
                        parse_error: None,
                        incomplete: true,
                    });
                }
            }
            AssistantMessageEvent::ToolCallDelta {
                content_index,
                delta,
                partial_arguments,
            } => {
                self.saw_block_events = true;
                if let Some(Some(ContentBlock::ToolCall {
                    arguments,
                    raw_arguments,
                    ..
                })) = self.slot_mut(*content_index)
                {
                    raw_arguments.push_str(delta);
                    if let Some(pa) = partial_arguments {
                        *arguments = pa.clone();
                    }
                }
            }
            AssistantMessageEvent::ToolCallEnd {
                content_index,
                id,
                name,
                arguments,
                raw_arguments,
                parse_error,
            } => {
                self.saw_block_events = true;
                if let Some(slot) = self.slot_mut(*content_index) {
                    *slot = Some(ContentBlock::ToolCall {
                        id: id.clone(),
                        name: name.clone(),
                        arguments: arguments.clone(),
                        raw_arguments: raw_arguments.clone(),
                        parse_error: parse_error.clone(),
                        incomplete: false,
                    });
                }
            }
            AssistantMessageEvent::Done { .. } => {}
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

pub(crate) async fn call_provider_turn(
    ctx: &Ctx,
    params: TurnCallParams<'_>,
    context: Context,
    clock: &dyn Clock,
    state: &mut RunState,
) -> ProviderStreamOutcome {
    let call_req = ProviderCallRequest {
        model: params.model_alias.map(|s| ModelRef::Alias(s.to_string())),
        context,
        options: params.provider_options.clone(),
    };
    let req_val = match serde_json::to_value(&call_req) {
        Ok(v) => v,
        Err(err) => {
            return ProviderStreamOutcome::ProviderError {
                kind: ProviderErrorKind::Protocol,
                message: format!("failed to serialize provider@1 request: {err}"),
                partial: None,
            };
        }
    };

    let call_opts = CallOptions::new().with_cancel(state.budget.cancel_token().clone());
    let open_res = match params.correlation_id {
        Some(cid) => {
            let _guard = cordis::core::enter_correlation(Some(Arc::from(cid)));
            ctx.call_iface_stream_with(PROVIDER_SERVICE_KEY, 1, "stream", req_val, call_opts)
        }
        None => ctx.call_iface_stream_with(PROVIDER_SERVICE_KEY, 1, "stream", req_val, call_opts),
    };
    let mut provider_stream = match open_res {
        Ok(stream) => stream,
        Err(err) => {
            if state.budget.is_cancelled() {
                return ProviderStreamOutcome::Cancelled { partial: None };
            }
            let (kind, msg) = classify_provider_call_error(&err);
            return ProviderStreamOutcome::ProviderError {
                kind,
                message: msg,
                partial: None,
            };
        }
    };

    let mut acc = PartialAccumulator::default();

    loop {
        let next_item = tokio::select! {
            biased;
            _ = state.budget.cancelled() => {
                drop(provider_stream);
                let partial = acc.snapshot(StopReason::Aborted, clock);
                add_partial_usage(&mut state.cumulative_usage, &partial);
                return ProviderStreamOutcome::Cancelled { partial };
            }
            _ = state.budget.wait_wall_deadline() => {
                drop(provider_stream);
                let partial = acc.snapshot(StopReason::Aborted, clock);
                add_partial_usage(&mut state.cumulative_usage, &partial);
                return ProviderStreamOutcome::WallTimeExceeded;
            }
            item = provider_stream.next() => item,
        };

        match next_item {
            Ok(Some(val)) => {
                let ev: AssistantMessageEvent = match serde_json::from_value(val) {
                    Ok(e) => e,
                    Err(err) => {
                        drop(provider_stream);
                        let partial = acc.snapshot(StopReason::Error, clock);
                        add_partial_usage(&mut state.cumulative_usage, &partial);
                        return ProviderStreamOutcome::ProviderError {
                            kind: ProviderErrorKind::Protocol,
                            message: format!(
                                "provider@1::stream emitted invalid AssistantMessageEvent: {err}"
                            ),
                            partial,
                        };
                    }
                };
                acc.on_event(&ev);
                state
                    .sink
                    .emit(
                        AgentEvent::ModelEvent {
                            turn: params.turn,
                            event: ev.clone(),
                        },
                        &state.budget,
                    )
                    .await;

                match ev {
                    AssistantMessageEvent::Done { message, .. } => {
                        state.cumulative_usage.saturating_add_assign(&message.usage);
                        return ProviderStreamOutcome::Done(message);
                    }
                    AssistantMessageEvent::Error {
                        error,
                        message,
                        partial,
                        ..
                    } => {
                        state.cumulative_usage.saturating_add_assign(&partial.usage);
                        return ProviderStreamOutcome::ProviderError {
                            kind: error,
                            message,
                            partial: Some(partial),
                        };
                    }
                    _ => {}
                }
            }
            Ok(None) => {
                let partial = acc.snapshot(StopReason::Error, clock);
                add_partial_usage(&mut state.cumulative_usage, &partial);
                return ProviderStreamOutcome::ProviderError {
                    kind: ProviderErrorKind::Protocol,
                    message: "provider@1 stream ended (EOF) without terminal Done/Error event"
                        .to_string(),
                    partial,
                };
            }
            Err(err) => {
                let stop_reason = if state.budget.is_cancelled() {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                let partial = acc.snapshot(stop_reason, clock);
                add_partial_usage(&mut state.cumulative_usage, &partial);
                if state.budget.is_cancelled() {
                    return ProviderStreamOutcome::Cancelled { partial };
                }
                let (kind, msg) = classify_provider_call_error(&err);
                return ProviderStreamOutcome::ProviderError {
                    kind,
                    message: msg,
                    partial,
                };
            }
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
        ContextStep::Ready(ctx) => {
            let sz = context_byte_size(&ctx);
            (ctx, sz)
        }
        ContextStep::Stop(directive) => return *directive,
    };

    let base_compaction_level = state.compaction_level;
    let mut overflow_attempt = 0u32;

    loop {
        let outcome = call_provider_turn(
            env.ctx,
            TurnCallParams {
                model_alias: plan.model_alias.as_deref(),
                provider_options: &plan.provider_options,
                correlation_id: plan.correlation_id.as_deref(),
                turn,
            },
            context,
            env.clock.as_ref(),
            state,
        )
        .await;

        match outcome {
            ProviderStreamOutcome::Cancelled { partial } => {
                state
                    .journal
                    .append_turn_aborted_best_effort("cancelled", env.clock.as_ref())
                    .await;
                return TurnDirective::Cancelled { partial };
            }
            ProviderStreamOutcome::WallTimeExceeded => {
                state
                    .journal
                    .append_turn_aborted_best_effort(
                        "wall_time_budget_exceeded",
                        env.clock.as_ref(),
                    )
                    .await;
                return TurnDirective::BudgetExceeded(BudgetExceededReason::WallTime);
            }
            ProviderStreamOutcome::ProviderError {
                kind: ProviderErrorKind::ContextLengthExceeded,
                message,
                partial,
            } if partial.as_ref().is_none_or(|p| p.content.is_empty())
                && !state.budget.is_aborted() =>
            {
                overflow_attempt = overflow_attempt.saturating_add(1);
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
                    ContextStep::Ready(Some((compacted, new_bytes))) => {
                        state.compaction_level =
                            base_compaction_level.saturating_add(overflow_attempt);
                        context = compacted;
                        sent_bytes = new_bytes;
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
            ProviderStreamOutcome::ProviderError {
                kind,
                message,
                partial,
            } => {
                return TurnDirective::Failed {
                    error: EngineError::from_provider(kind, message),
                    partial,
                };
            }
            ProviderStreamOutcome::Done(assistant_msg) => {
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

/// Project authoritative history through [`ContextPolicy::prepare_context`], raced against
/// run cancellation and wall-clock deadline so custom async summarizers never hang abort.
async fn assemble_context(
    plan: &FrozenRunPlan,
    env: &ToolPhaseContext<'_>,
    turn: u32,
    state: &mut RunState,
) -> ContextStep<Context> {
    let tool_choice = effective_tool_choice(plan, state.budget.turns());
    let sys = state.journal.effective_system_prompt();
    let cancel = state.budget.child_cancel();
    let fut = env.policies.context.prepare_context(ContextView {
        session_id: &plan.session_id,
        run_id: &plan.run_id,
        turn,
        model_alias: plan.model_alias.as_deref(),
        system_prompt: sys.as_deref(),
        messages: state.journal.messages(),
        tools: &env.catalog.definitions,
        tool_choice: tool_choice.as_ref(),
        compaction_level: state.compaction_level,
        ctx: env.ctx,
        cancel: &cancel,
    });
    let res = tokio::select! {
        biased;
        _ = state.budget.cancelled() => {
            cancel.cancel();
            state.journal.append_turn_aborted_best_effort("cancelled", env.clock.as_ref()).await;
            return ContextStep::Stop(Box::new(TurnDirective::Cancelled { partial: None }));
        }
        _ = state.budget.wait_wall_deadline() => {
            cancel.cancel();
            state
                .journal
                .append_turn_aborted_best_effort("wall_time_budget_exceeded", env.clock.as_ref())
                .await;
            return ContextStep::Stop(Box::new(TurnDirective::BudgetExceeded(
                BudgetExceededReason::WallTime,
            )));
        }
        out = fut => out,
    };
    match res {
        Ok(ctx) => ContextStep::Ready(ctx),
        Err(error) => ContextStep::Stop(Box::new(TurnDirective::Failed {
            error,
            partial: None,
        })),
    }
}

#[allow(clippy::too_many_arguments)]
async fn retry_context_after_overflow(
    plan: &FrozenRunPlan,
    env: &ToolPhaseContext<'_>,
    turn: u32,
    base_compaction_level: u32,
    attempt: u32,
    prev_bytes: usize,
    state: &mut RunState,
) -> ContextStep<Option<(Context, usize)>> {
    let tool_choice = effective_tool_choice(plan, state.budget.turns());
    let sys = state.journal.effective_system_prompt();
    let cancel = state.budget.child_cancel();
    let fut = env.policies.context.on_context_overflow(
        ContextView {
            session_id: &plan.session_id,
            run_id: &plan.run_id,
            turn,
            model_alias: plan.model_alias.as_deref(),
            system_prompt: sys.as_deref(),
            messages: state.journal.messages(),
            tools: &env.catalog.definitions,
            tool_choice: tool_choice.as_ref(),
            compaction_level: base_compaction_level,
            ctx: env.ctx,
            cancel: &cancel,
        },
        attempt,
    );
    let res = tokio::select! {
        biased;
        _ = state.budget.cancelled() => {
            cancel.cancel();
            state.journal.append_turn_aborted_best_effort("cancelled", env.clock.as_ref()).await;
            return ContextStep::Stop(Box::new(TurnDirective::Cancelled { partial: None }));
        }
        _ = state.budget.wait_wall_deadline() => {
            cancel.cancel();
            state
                .journal
                .append_turn_aborted_best_effort("wall_time_budget_exceeded", env.clock.as_ref())
                .await;
            return ContextStep::Stop(Box::new(TurnDirective::BudgetExceeded(
                BudgetExceededReason::WallTime,
            )));
        }
        out = fut => out,
    };
    match res {
        Ok(Some(compacted)) => {
            let new_bytes = context_byte_size(&compacted);
            if new_bytes < prev_bytes {
                ContextStep::Ready(Some((compacted, new_bytes)))
            } else {
                ContextStep::Ready(None)
            }
        }
        Ok(None) | Err(_) => ContextStep::Ready(None),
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
            let save = if !msg.content.is_empty() {
                state
                    .journal
                    .commit_and_persist_assistant(msg.clone())
                    .await
            } else {
                state.journal.flush_delta().await
            };
            match save {
                Ok(()) => TurnDirective::Complete {
                    stop_reason: msg.stop_reason,
                    final_message: msg,
                },
                Err(error) => TurnDirective::Failed {
                    error,
                    partial: Some(msg),
                },
            }
        }
        RouteAction::CompleteDirect => {
            match state
                .journal
                .commit_and_persist_assistant(msg.clone())
                .await
            {
                Ok(()) => TurnDirective::Complete {
                    stop_reason: msg.stop_reason,
                    final_message: msg,
                },
                Err(error) => TurnDirective::Failed {
                    error,
                    partial: Some(msg),
                },
            }
        }
        RouteAction::CompleteWithSteerCheckpoint => {
            if let Err(error) = state
                .journal
                .commit_and_persist_assistant(msg.clone())
                .await
            {
                return TurnDirective::Failed {
                    error,
                    partial: Some(msg),
                };
            }
            if state.budget.has_remaining_turn_budget() {
                if let Some(steers) = env.coordinator.try_finish_or_drain_steers(guard) {
                    return match state.journal.apply_steers(steers, env.clock.as_ref()).await {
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
                        Err(error) => TurnDirective::Failed {
                            error,
                            partial: None,
                        },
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

pub(crate) async fn run_with_correlation<F, T>(correlation_id: Option<&str>, fut: F) -> T
where
    F: Future<Output = T>,
{
    match correlation_id {
        Some(cid) => scope_correlation(cid, fut).await,
        None => fut.await,
    }
}

fn add_partial_usage(cumulative_usage: &mut Usage, partial: &Option<AssistantMessage>) {
    if let Some(p) = partial {
        cumulative_usage.saturating_add_assign(&p.usage);
    }
}
