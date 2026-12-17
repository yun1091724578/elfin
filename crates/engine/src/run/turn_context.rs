//! Per-run resource preparation (tool catalog, model capabilities, persistent recovery
//! initialization) and `ContextPolicy` projection / overflow retry helpers (kept below `run::turn`
//! and independent of `run::tool_phase` to preserve a strict intra-crate DAG).

use crate::budget::{AbortReason, BudgetGuard};
use crate::error::EngineError;
use crate::policy::context::{sanitize_context_for_recovery, ContextView, PreparedContext};
use crate::policy::EnginePolicies;
use crate::run::recovery::settle_overflow_retry;
use crate::run::settle::{Settlement, TurnDirective};
use crate::run::state::{run_with_correlation, FrozenRunPlan, RunState};
use crate::session::{Clock, SessionCoordinator};
use crate::tools::FrozenToolCatalog;
use corin::core::{CallOptions, Ctx};
use elfin_contracts::ProviderContractClient;
use elfin_ir::{
    context_request_fingerprint, AgentEvent, AssistantMessage, BudgetExceededReason, Context,
    Message, SessionRecoveryState, ToolChoice, Usage,
};
use std::sync::Arc;

pub(crate) struct TurnContextEnv<'a> {
    pub(crate) ctx: &'a Ctx,
    pub(crate) catalog: &'a FrozenToolCatalog,
    pub(crate) clock: &'a Arc<dyn Clock>,
    pub(crate) policies: &'a EnginePolicies,
}

pub(crate) enum ContextStep<T> {
    Ready(T),
    Stop(Box<TurnDirective>),
}

/// Snapshot tool catalog, refresh host prompt if configured, resolve the active model's
/// capabilities (`context_window`, `max_output_tokens`, `reasoning`), initialize persistent
/// `SessionRecoveryState` keyed by `provider:model`, and precompute the request fingerprint.
pub(crate) async fn prepare_run_resources(
    ctx: &Ctx,
    coordinator: &SessionCoordinator,
    plan: &FrozenRunPlan,
    state: &mut RunState,
) -> std::result::Result<FrozenToolCatalog, Box<Settlement>> {
    let catalog_res = tokio::select! {
        biased;
        _ = state.budget.cancelled() => {
            return Err(Box::new(Settlement::cancelled(None, None)));
        }
        _ = state.budget.wait_wall_deadline() => {
            return Err(Box::new(Settlement::budget_exceeded(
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
    let catalog = catalog_res.map_err(|err| Box::new(Settlement::failed(err, None, None)))?;
    if let Some(resolve) = plan
        .run_prompt
        .clone()
        .filter(|_| plan.requested_system_prompt.is_none())
    {
        let specs = catalog
            .definitions
            .iter()
            .filter_map(|d| catalog.get(&d.name).cloned())
            .collect();
        let read_only = catalog.read_only_mode;
        let cancel = state.budget.child_cancel();
        let prompt = tokio::select! {
            biased;
            _ = state.budget.cancelled() => return Err(Box::new(Settlement::cancelled(None, None))),
            _ = state.budget.wait_wall_deadline() => {
                cancel.cancel();
                return Err(Box::new(Settlement::budget_exceeded(BudgetExceededReason::WallTime, None)));
            }
            value = corin::core::run_blocking_io(cancel.clone(), move |_| resolve(specs, read_only)) => value,
        }
        .map_err(|err| {
            Box::new(Settlement::failed(
                EngineError::protocol(format!("prepare run prompt: {err}")),
                None,
                None,
            ))
        })?;
        state.journal.refresh_prompt(prompt);
        state.usage_checkpoint = state.journal.usage_checkpoint().cloned();
    }
    let resolved = resolve_run_model(
        ctx,
        plan.model_alias.as_deref(),
        plan.correlation_id.as_deref(),
        &state.budget,
    )
    .await;
    let model = match &resolved {
        ResolvedRunModel::Found(m) => Some(m.as_ref()),
        ResolvedRunModel::NotFound | ResolvedRunModel::TransientError => None,
    };
    if plan.budget.max_cost_usd.is_some()
        && !state.budget.is_aborted()
        && !model.is_some_and(|m| {
            [m.cost.input, m.cost.output]
                .into_iter()
                .all(|v| v.is_finite() && v > 0.0)
        })
    {
        return Err(Box::new(Settlement::failed(
            EngineError::bad_request(
                "USD budget requires known input and output pricing for the selected model",
            ),
            None,
            None,
        )));
    }
    let transient_list_error = matches!(resolved, ResolvedRunModel::TransientError);
    let active_model_key = match resolved {
        ResolvedRunModel::Found(m) => {
            if m.context_window > 0 {
                state.model_context_window = Some(m.context_window);
            }
            if m.max_tokens > 0 {
                state.model_max_output_tokens = Some(m.max_tokens);
            }
            state.model_reasoning = m.reasoning;
            if state.model_context_window.is_none() || state.model_max_output_tokens.is_none() {
                if let Some(spec) = elfin_ir::catalog::lookup_known_model(&m.id) {
                    state
                        .model_context_window
                        .get_or_insert(spec.context_window);
                    state.model_max_output_tokens.get_or_insert(spec.max_tokens);
                }
            }
            let key = if !m.provider.trim().is_empty() || !m.id.trim().is_empty() {
                SessionRecoveryState::model_key(&m.provider, &m.id)
            } else {
                SessionRecoveryState::model_key("", &m.alias)
            };
            coordinator.record_active_model_key(
                &plan.session_id,
                plan.model_alias.as_deref(),
                &key,
            );
            key
        }
        ResolvedRunModel::TransientError => {
            if let Some(alias) = plan.model_alias.as_deref() {
                if let Some(spec) = elfin_ir::catalog::lookup_known_model(alias) {
                    state.model_context_window = Some(spec.context_window);
                    state.model_max_output_tokens = Some(spec.max_tokens);
                    state.model_reasoning = spec.reasoning;
                }
            }
            // On transient `list_models()` failure, preserve the previously resolved
            // `provider:model` key instead of flipping to `:alias` and wiping recovery /
            // `UsageCheckpoint`.
            coordinator
                .cached_active_model_key(&plan.session_id, plan.model_alias.as_deref())
                .or_else(|| {
                    let alias_unchanged = match (
                        coordinator.last_session_model(&plan.session_id),
                        plan.model_alias.as_deref(),
                    ) {
                        (Some(prev), Some(curr)) => prev == curr,
                        _ => true,
                    };
                    if !alias_unchanged {
                        return None;
                    }
                    state
                        .journal
                        .messages()
                        .iter()
                        .rev()
                        .find_map(|msg| match msg {
                            Message::Assistant(asst)
                                if !asst.provider.trim().is_empty()
                                    || !asst.model.trim().is_empty() =>
                            {
                                Some(SessionRecoveryState::model_key(&asst.provider, &asst.model))
                            }
                            _ => None,
                        })
                        .or_else(|| {
                            let rec = state.journal.recovery();
                            rec.strip_images_for
                                .clone()
                                .or_else(|| rec.strip_reasoning_for.clone())
                        })
                })
                .unwrap_or_else(|| {
                    SessionRecoveryState::model_key(
                        "",
                        plan.model_alias.as_deref().unwrap_or("default"),
                    )
                })
        }
        ResolvedRunModel::NotFound => {
            if let Some(alias) = plan.model_alias.as_deref() {
                if let Some(spec) = elfin_ir::catalog::lookup_known_model(alias) {
                    state.model_context_window = Some(spec.context_window);
                    state.model_max_output_tokens = Some(spec.max_tokens);
                    state.model_reasoning = spec.reasoning;
                }
            }
            SessionRecoveryState::model_key("", plan.model_alias.as_deref().unwrap_or("default"))
        }
    };

    // Hydrate persisted provider-recovery flags for the active `provider:model` key, clearing
    // stale workarounds (and any stale UsageCheckpoint from the previous model) on confirmed
    // model switch (never on transient `list_models()` failure).
    let mut rec = state.journal.recovery().clone();
    if !transient_list_error && rec.clear_if_model_changed(&active_model_key) {
        state.journal.set_recovery(rec.clone());
        state.journal.set_usage_checkpoint(None);
        state.usage_checkpoint = None;
    }
    state.strip_images = rec.should_strip_images(&active_model_key);
    state.strip_reasoning = rec.should_strip_reasoning(&active_model_key);
    state.active_model_key = Some(active_model_key);

    // Precompute the request-envelope fingerprint once per run (tool schemas and system prompt
    // are frozen for the rest of the run; invalidated in `turn.rs` if recovery toggles strip flags).
    state.cached_request_fingerprint = Some(context_request_fingerprint(
        plan.model_alias.as_deref(),
        state.journal.effective_system_prompt().as_deref(),
        &catalog.definitions,
        state.strip_images,
        state.strip_reasoning,
    ));

    Ok(catalog)
}

enum ResolvedRunModel {
    Found(Box<elfin_ir::WireModelSummary>),
    NotFound,
    TransientError,
}

async fn resolve_run_model(
    ctx: &Ctx,
    model_alias: Option<&str>,
    correlation_id: Option<&str>,
    budget: &BudgetGuard,
) -> ResolvedRunModel {
    if budget.is_aborted() {
        return ResolvedRunModel::TransientError;
    }
    let mut call_opts = CallOptions::new().with_cancel(budget.cancel_token().clone());
    if let Some(cid) = correlation_id {
        call_opts = call_opts.with_correlation_id(cid);
    }
    let client = ProviderContractClient::new(ctx).with_options(call_opts);
    let models = tokio::select! {
        biased;
        _ = budget.cancelled() => return ResolvedRunModel::TransientError,
        _ = budget.wait_wall_deadline() => return ResolvedRunModel::TransientError,
        res = client.list_models() => match res {
            Ok(v) => v,
            Err(_) => return ResolvedRunModel::TransientError,
        },
    };
    let matched = match model_alias {
        Some(alias) => models.iter().find(|m| m.alias == alias),
        None => models
            .iter()
            .find(|m| m.is_default)
            .or_else(|| (models.len() == 1).then(|| &models[0])),
    };
    match matched {
        Some(m) => ResolvedRunModel::Found(Box::new(m.clone())),
        None => ResolvedRunModel::NotFound,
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

/// Project authoritative history through [`ContextPolicy`] (normal or overflow retry), raced
/// against run cancellation and wall-clock deadline so custom async summarizers never hang abort.
async fn project_context_step(
    plan: &FrozenRunPlan,
    env: &TurnContextEnv<'_>,
    turn: u32,
    compaction_level: u32,
    overflow_attempt: Option<u32>,
    state: &mut RunState,
) -> ContextStep<Option<PreparedContext>> {
    let tool_choice = effective_tool_choice(plan, state.budget.turns());
    let sys = state.journal.effective_system_prompt();
    let live_wire_profile = elfin_ir::ContextWireProfile::from_wire_options(&plan.provider_options);
    let cancel = state.budget.child_cancel();
    let view = ContextView {
        session_id: &plan.session_id,
        run_id: &plan.run_id,
        turn,
        model_alias: plan.model_alias.as_deref(),
        model_context_window: state.model_context_window,
        model_max_output_tokens: state.model_max_output_tokens,
        model_reasoning: state.model_reasoning,
        summarizer_model: None,
        system_prompt: sys.as_deref(),
        messages: state.journal.messages(),
        compaction_checkpoint: state.journal.compaction(),
        tools: &env.catalog.definitions,
        tool_choice: tool_choice.as_ref(),
        compaction_level,
        usage_checkpoint: state.usage_checkpoint.as_ref(),
        strip_images: state.strip_images,
        strip_reasoning: state.strip_reasoning,
        live_wire_profile: Some(&live_wire_profile),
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
                if state.budget.missing_metering() {
                    return ContextStep::Stop(Box::new(TurnDirective::Failed {
                        error: EngineError::protocol(
                            "USD budget requires complete summarizer usage and cost",
                        ),
                        partial: None,
                    }));
                }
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
                if state.budget.missing_metering() {
                    return ContextStep::Stop(Box::new(TurnDirective::Failed {
                        error: EngineError::protocol(
                            "USD budget requires complete summarizer usage and cost",
                        ),
                        partial: None,
                    }));
                }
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

pub(crate) async fn assemble_context(
    plan: &FrozenRunPlan,
    env: &TurnContextEnv<'_>,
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

pub(crate) async fn retry_context_after_overflow(
    plan: &FrozenRunPlan,
    env: &TurnContextEnv<'_>,
    turn: u32,
    base_compaction_level: u32,
    mut attempt: u32,
    prev_bytes: usize,
    state: &mut RunState,
) -> ContextStep<Option<(PreparedContext, u32, u32, usize)>> {
    while attempt <= crate::run::recovery::MAX_OVERFLOW_RETRIES_HARD_CAP {
        match project_context_step(plan, env, turn, base_compaction_level, Some(attempt), state)
            .await
        {
            ContextStep::Ready(Some(mut prepared)) => {
                sanitize_context_for_recovery(
                    &mut prepared.context,
                    state.strip_images,
                    state.strip_reasoning,
                );
                if let Some((next_level, new_bytes)) =
                    settle_overflow_retry(base_compaction_level, attempt, prev_bytes, &prepared)
                {
                    return ContextStep::Ready(Some((prepared, attempt, next_level, new_bytes)));
                }
                attempt = attempt.saturating_add(1);
            }
            ContextStep::Ready(None) => return ContextStep::Ready(None),
            ContextStep::Stop(d) => return ContextStep::Stop(d),
        }
    }
    ContextStep::Ready(None)
}

pub(crate) fn record_turn_usage(state: &mut RunState, usage: &Usage) {
    state.cumulative_usage.saturating_add_assign(usage);
    state.budget.record_usage_cost(usage);
}

pub(crate) fn record_partial_turn_usage(state: &mut RunState, usage: &Usage) {
    state.cumulative_usage.saturating_add_assign(usage);
    state.budget.record_partial_usage_cost(usage);
}

pub(crate) fn add_partial_usage(state: &mut RunState, partial: &Option<AssistantMessage>) {
    if let Some(p) = partial {
        let has_usage = p.usage.prompt_tokens() > 0 || p.usage.output > 0 || p.usage.cost.is_some();
        if has_usage {
            record_partial_turn_usage(state, &p.usage);
        }
    }
}

pub(crate) fn attach_ephemeral_turn_hint(context: &mut Context, hint: &str) {
    match context.messages.last_mut() {
        Some(Message::ToolResult(tr)) => {
            tr.context_blocks.push(hint.to_string());
        }
        Some(Message::User { content, .. }) => {
            content.push(elfin_ir::UserContent::text(format!("\n\n{hint}")));
        }
        _ => {
            context
                .messages
                .push(Message::synthetic_user_text(hint.to_string(), 0));
        }
    }
}

pub(crate) async fn emit_turn_withdrawn_if_needed(
    turn: u32,
    reason: &str,
    withdrawn_chars: usize,
    state: &mut RunState,
) {
    if withdrawn_chars > 0 {
        state
            .sink
            .emit(
                AgentEvent::TurnWithdrawn {
                    turn,
                    reason: reason.to_string(),
                    withdrawn_chars,
                },
                &state.budget,
            )
            .await;
    }
}

pub(crate) async fn settle_steered_turn(
    turn: u32,
    llm_called: bool,
    session_id: &str,
    coordinator: &SessionCoordinator,
    clock: &dyn Clock,
    state: &mut RunState,
) -> TurnDirective {
    let steers = coordinator.drain_steers(session_id);
    match state
        .journal
        .apply_steers(steers, clock, &state.budget)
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
            if llm_called {
                state.budget.record_turn_completed();
            }
            TurnDirective::Continue
        }
        Err(error) => state.settle_journal_error(error, None, clock).await,
    }
}
