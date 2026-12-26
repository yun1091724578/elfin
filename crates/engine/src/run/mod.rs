//! Core ReAct run state machine decomposed by single responsibility (ADR 0002 §3):
//! `route`, `journal`, `settle`, `state`, `tool_phase`, `turn`.

mod accumulator;
mod cache_telemetry;
mod controlled;
mod journal;
pub(crate) use controlled::{paired, ControlledJournal};
mod provider_stream;
mod recovery;
pub(crate) mod route;
mod settle;
mod state;
mod tool_phase;
mod turn;
mod turn_context;

pub(crate) use state::{FrozenRunPlan, RunState};

use crate::budget::BudgetGuard;
use crate::error::EngineError;
use crate::event::{EventSink, TerminalEventBundle};
use crate::policy::EnginePolicies;
use crate::run::journal::SessionJournal;
use crate::run::settle::{settle_run, RunCounters, Settlement};
use crate::run::tool_phase::{ToolPhaseConfig, ToolPhaseContext};
use crate::run::turn::run_one_turn;
use crate::run::turn_context::prepare_run_resources;
use crate::session::{Clock, SessionCoordinator, SessionRunGuard, SessionStore};
use crate::tools::FrozenToolCatalog;
use corin::core::{CancelToken, Ctx};
use elfin_ir::{AgentEvent, AgentEventEnvelope, BudgetExceededReason, RunResult, Usage};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

pub(crate) struct LoopRuntime {
    pub(crate) controlled: Option<ControlledJournal>,
    pub(crate) ctx: Ctx,
    pub(crate) store: Arc<dyn SessionStore>,
    pub(crate) coordinator: Arc<SessionCoordinator>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) policies: EnginePolicies,
    pub(crate) cancel: CancelToken,
    pub(crate) lifecycle_cancel: CancelToken,
    pub(crate) event_tx: mpsc::Sender<AgentEventEnvelope>,
    pub(crate) terminal_event_tx: oneshot::Sender<TerminalEventBundle>,
    pub(crate) terminal_result_tx: oneshot::Sender<RunResult>,
}

struct RunExecution {
    plan: FrozenRunPlan,
    guard: SessionRunGuard,
    ctx: Ctx,
    coordinator: Arc<SessionCoordinator>,
    clock: Arc<dyn Clock>,
    policies: EnginePolicies,
    catalog: FrozenToolCatalog,
    state: RunState,
}

pub(crate) async fn execute_run(plan: FrozenRunPlan, guard: SessionRunGuard, rt: LoopRuntime) {
    match BudgetGuard::resolve_wall_deadline(plan.budget.max_wall_time_ms) {
        Ok(dl) => RunExecution::new(plan, guard, rt, dl).run().await,
        Err(err) => RunExecution::new(plan, guard, rt, None).fail(err).await,
    }
}

impl RunExecution {
    fn new(
        plan: FrozenRunPlan,
        guard: SessionRunGuard,
        rt: LoopRuntime,
        wall_deadline: Option<Instant>,
    ) -> Self {
        let sink = EventSink::new(
            plan.session_id.clone(),
            plan.run_id.clone(),
            Arc::clone(&rt.clock),
            rt.event_tx,
            rt.terminal_event_tx,
            rt.terminal_result_tx,
        )
        .with_observers(rt.ctx.clone(), rt.policies.observers.clone());
        let mut state = RunState {
            budget: BudgetGuard::new(plan.budget, rt.cancel, wall_deadline, plan.soft_budget),
            journal: SessionJournal::new(
                plan.session_id.clone(),
                rt.store,
                Arc::clone(&rt.coordinator),
                rt.lifecycle_cancel,
                plan.store_timeout,
            ),
            sink,
            cumulative_usage: Usage::default(),
            compaction_level: 0,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            model_omit_prior_turn_reasoning: false,
            active_model_key: None,
            cached_request_fingerprint: None,
            strip_images: false,
            strip_reasoning: false,
            usage_checkpoint: None,
            last_compaction_thresholds: None,
            last_turn_prompt_tokens: None,
            cache_telemetry: cache_telemetry::PromptCacheTelemetry::default(),
            consecutive_thinking_truncations: 0,
            pending_ephemeral_turn_hint: None,
            cached_skill_restoration: None,
            active_overlay_fingerprint: None,
        };
        state.journal.controlled = rt.controlled;
        Self {
            plan,
            guard,
            ctx: rt.ctx,
            coordinator: rt.coordinator,
            clock: rt.clock,
            policies: rt.policies,
            catalog: FrozenToolCatalog::empty(false),
            state,
        }
    }

    async fn run(mut self) {
        self.state
            .sink
            .emit(
                AgentEvent::RunStarted {
                    session_id: self.plan.session_id.clone(),
                    run_id: self.plan.run_id.clone(),
                    client_run_id: self.plan.client_run_id.clone(),
                    parent_run_id: self.plan.parent_run_id.clone(),
                },
                &self.state.budget,
            )
            .await;

        if let Err(err) = self
            .state
            .journal
            .load(
                self.plan.requested_system_prompt.as_ref(),
                self.plan.default_system_prompt.as_ref(),
                &self.state.budget,
                self.clock.as_ref(),
            )
            .await
        {
            if let Some(abort) = self.state.budget.check_abort() {
                return self.finish(Settlement::from_abort(abort, None)).await;
            }
            return self.fail(err).await;
        }
        self.state.usage_checkpoint = self.state.journal.usage_checkpoint().cloned();

        if self.plan.resume
            && self.plan.initial_input.is_empty()
            && self.state.journal.messages().is_empty()
        {
            let err = EngineError::bad_request("cannot resume an empty session without input");
            return self.fail(err).await;
        }

        match prepare_run_resources(&self.ctx, &self.coordinator, &self.plan, &mut self.state).await
        {
            Ok(cat) => self.catalog = cat,
            Err(settlement) => return self.finish(*settlement).await,
        }

        if self.plan.provide_review_intent && !self.plan.resume && self.plan.parent_run_id.is_none()
        {
            // Do not guess at multimodal/compound inputs, truncate a restriction or
            // treat subagent instructions, workspace files or tool output as consent.
            if let [elfin_ir::UserContent::Text { text }] = self.plan.initial_input.as_slice() {
                if !text.trim().is_empty()
                    && text.len() <= 4096
                    && elfin_ir::redact_secrets_in_text(text) == *text
                {
                    self.state.journal.review_intent = Some(elfin_ir::ReviewIntent {
                        user_request: text.clone(),
                        model_alias: self.plan.model_alias.clone(),
                    });
                }
            }
        }
        // SessionStart hook & initial frozen L1 skills catalog run once BEFORE staging the first
        // user prompt so normal first runs preserve a single immutable KV-cache prefix.
        let is_new_session = self.state.journal.messages().is_empty();
        if is_new_session && self.ctx.get(elfin_ir::HOOKS_SERVICE_KEY).is_some() {
            let hook_req = elfin_ir::HookRunRequest {
                event: elfin_ir::HookEvent::SessionStart,
                session_id: self.plan.session_id.clone(),
                run_id: self.plan.run_id.clone(),
                turn: Some(0),
                tool_call_id: None,
                tool_name: None,
                tool_input: None,
                tool_output: None,
                is_error: false,
                stop_reason: None,
                stop_hook_active: false,
            };
            if let Ok(outcome) = crate::policy::hooks::run_hooks_if_mounted(
                &self.ctx,
                hook_req,
                self.state.budget.cancel_token(),
            )
            .await
            {
                self.state
                    .sink
                    .emit_hook_records(outcome.records, &self.state.budget)
                    .await;
                if !outcome.additional_context.is_empty() {
                    let joined = outcome
                        .additional_context
                        .iter()
                        .map(|s| crate::policy::hooks::sanitize_hook_context_block(s))
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    self.state.journal.stage_synthetic_user_text(
                        format!("[SessionStart hook]\n{joined}"),
                        self.clock.now_ms(),
                    );
                }
            }
        }

        // Stage the frozen non-system L1 `<available_skills>` block ONLY when both `skills@1` AND
        // the `skill` tool are exposed in `FrozenToolCatalog` (never advertising a phantom tool
        // under `--no-tools` or standalone `ToolsPlugin`). Also handles sessions that started with
        // 0 trusted skills (e.g. untrusted project repo) and later gained skills via `/skills trust`
        // before any HardCompact checkpoint exists.
        let has_compaction_cp = self
            .state
            .journal
            .compaction()
            .is_some_and(|cp| cp.covered_until > 0);
        let should_stage_l1 = self.catalog.get("skill").is_some()
            && self.ctx.get(elfin_ir::SKILLS_SERVICE_KEY).is_some()
            && (is_new_session
                || (!has_compaction_cp
                    && !crate::policy::skills::session_has_l1_catalog(
                        self.state.journal.messages(),
                    )));
        if should_stage_l1 {
            let l1_cancel = self.state.budget.child_cancel();
            let l1_fut = crate::policy::skills::fetch_l1_catalog_block(
                &self.ctx,
                self.plan.correlation_id.as_deref(),
                &l1_cancel,
            );
            let catalog_block = tokio::select! {
                biased;
                _ = self.state.budget.cancelled() => {
                    l1_cancel.cancel();
                    None
                }
                _ = self.state.budget.wait_wall_deadline() => {
                    l1_cancel.cancel();
                    None
                }
                res = l1_fut => res,
            };
            if let Some(catalog_block) = catalog_block {
                self.state
                    .journal
                    .stage_synthetic_user_text(catalog_block, self.clock.now_ms());
            }
        }

        if self
            .state
            .journal
            .controlled
            .as_ref()
            .is_some_and(|control| control.synthetic)
        {
            self.state.journal.stage_synthetic_user_text("<goal_continue>Continue the existing goal within its current permissions.</goal_continue>".into(),self.clock.now_ms());
        } else if !self.plan.initial_input.is_empty() {
            if let Some(control) = &mut self.state.journal.controlled {
                control.input_staged = true;
            }
            self.state
                .journal
                .stage_user_input(self.plan.initial_input.clone(), self.clock.now_ms());
        } else if self.plan.resume {
            if let Some(elfin_ir::Message::Assistant(last_asst)) =
                self.state.journal.messages().last()
            {
                let has_tool_calls = last_asst
                    .content
                    .iter()
                    .any(|b| matches!(b, elfin_ir::ContentBlock::ToolCall { .. }));
                if !has_tool_calls {
                    let prompt = if matches!(
                        last_asst.stop_reason,
                        elfin_ir::StopReason::Interrupted
                            | elfin_ir::StopReason::Error
                            | elfin_ir::StopReason::Length
                    ) {
                        "<resume_continue>The previous assistant response did not complete. Continue from where you left off without repeating text already shown.</resume_continue>"
                    } else {
                        "<resume_continue>Continue from the previous assistant message.</resume_continue>"
                    };
                    // Attach ephemerally to the outbound wire Context rather than mutating the
                    // authoritative SessionJournal so resumed transcripts stay clean while still
                    // ending legally on `role: "user"` across all providers (e.g. Anthropic 4.x).
                    self.state.pending_ephemeral_turn_hint = Some(prompt.to_string());
                }
            }
        }

        let mut env = ToolPhaseContext {
            ctx: &self.ctx,
            catalog: &self.catalog,
            coordinator: &self.coordinator,
            clock: &self.clock,
            policies: &self.policies,
            cfg: ToolPhaseConfig::from_plan(&self.plan),
        };
        let mut consecutive_stop_blocks: u32 = 0;
        loop {
            if let Some(abort) = self.state.budget.check_abort() {
                self.state
                    .journal
                    .append_turn_aborted_best_effort(
                        abort.turn_aborted_label(),
                        self.clock.as_ref(),
                    )
                    .await;
                let last = self.state.journal.last_committed_assistant();
                return self.finish(Settlement::from_abort(abort, last)).await;
            }
            if !self.state.budget.has_remaining_turn_budget() {
                let last = self.state.journal.last_committed_assistant();
                return self
                    .finish(Settlement::budget_exceeded(
                        BudgetExceededReason::MaxTurns,
                        last,
                    ))
                    .await;
            }
            if !self.state.budget.has_remaining_cost_budget() {
                let last = self.state.journal.last_committed_assistant();
                return self
                    .finish(Settlement::budget_exceeded(
                        BudgetExceededReason::MaxCostUsd,
                        last,
                    ))
                    .await;
            }

            let mut directive = run_one_turn(&self.plan, &mut env, &mut self.state).await;
            if let crate::run::settle::TurnDirective::Complete { stop_reason, .. } = &directive {
                let checkpoint = *stop_reason == elfin_ir::StopReason::Stop;
                // Queued input takes precedence over Stop hooks. Keep the slot Running
                // until no hook can request another turn, then atomically drain or close.
                if self.ctx.get(elfin_ir::HOOKS_SERVICE_KEY).is_some()
                    && !(checkpoint && self.coordinator.has_pending_steer(&self.plan.session_id))
                    && consecutive_stop_blocks < crate::policy::MAX_STOP_HOOK_BLOCKS
                    && self.state.budget.has_remaining_turn_budget()
                    && self.state.budget.has_remaining_cost_budget()
                {
                    let hook_req = elfin_ir::HookRunRequest {
                        event: elfin_ir::HookEvent::Stop,
                        session_id: self.plan.session_id.clone(),
                        run_id: self.plan.run_id.clone(),
                        turn: Some(self.state.budget.turns()),
                        tool_call_id: None,
                        tool_name: None,
                        tool_input: None,
                        tool_output: None,
                        is_error: false,
                        stop_reason: Some(format!("{stop_reason:?}")),
                        stop_hook_active: consecutive_stop_blocks > 0,
                    };
                    if let Ok(outcome) = crate::policy::hooks::run_hooks_if_mounted(
                        &self.ctx,
                        hook_req,
                        self.state.budget.cancel_token(),
                    )
                    .await
                    {
                        self.state
                            .sink
                            .emit_hook_records(outcome.records, &self.state.budget)
                            .await;
                        if outcome.decision != elfin_ir::HookDecision::Allow {
                            consecutive_stop_blocks += 1;
                            if consecutive_stop_blocks == crate::policy::MAX_STOP_HOOK_BLOCKS {
                                if let Some(control) = &mut self.state.journal.controlled {
                                    control
                                        .blockers
                                        .push(elfin_ir::goal::ExecutionBlocker::GuardExhausted);
                                }
                            }
                            let reason = outcome
                                .reason
                                .map(|r| crate::policy::hooks::sanitize_hook_context_block(&r))
                                .unwrap_or_else(|| {
                                    "Stop hook prevented finishing; address the checks and continue."
                                        .to_string()
                                });
                            self.state.journal.stage_synthetic_user_text(
                                format!(
                                    "[Stop hook blocked completion ({consecutive_stop_blocks}/{})]: {reason}",
                                    crate::policy::MAX_STOP_HOOK_BLOCKS
                                ),
                                self.clock.now_ms(),
                            );
                            continue;
                        }
                    }
                }
                // A cancellation or deadline during the hook must use the loop's abort path.
                if self.state.budget.is_aborted() {
                    continue;
                }
                if checkpoint && self.state.budget.can_continue_turn() {
                    if let Some(steers) = self
                        .coordinator
                        .try_begin_closing_or_drain_steers(&mut self.guard)
                    {
                        directive = turn_context::apply_drained_steers(
                            self.state.budget.turns(),
                            false,
                            steers,
                            self.clock.as_ref(),
                            &mut self.state,
                        )
                        .await;
                    }
                }
            }
            let is_completed = matches!(
                directive,
                crate::run::settle::TurnDirective::Complete { .. }
            );
            let last = self.state.journal.last_committed_assistant();
            if let Some(settlement) = Settlement::from_directive(directive, last) {
                if is_completed {
                    self.state.book_boundary_compaction_if_needed();
                }
                return self.finish(settlement).await;
            }
        }
    }

    async fn fail(self, err: EngineError) {
        self.finish(Settlement::failed(err, None, None)).await;
    }

    async fn finish(mut self, settlement: Settlement) {
        self.state
            .journal
            .flush_recovery_terminal_best_effort()
            .await;
        if let Some(control) = self.state.journal.controlled.take() {
            control.freeze(&self.state.budget);
        }
        let failed_steers = self.state.journal.take_failed_steers();
        let counters = RunCounters {
            session_id: self.plan.session_id,
            run_id: self.plan.run_id,
            client_run_id: self.plan.client_run_id,
            parent_run_id: self.plan.parent_run_id,
            turns: self.state.budget.turns(),
            tool_calls: self.state.budget.tool_calls_executed(),
            usage: self.state.cumulative_usage,
        };
        settle_run(
            counters,
            failed_steers,
            &self.coordinator,
            &mut self.guard,
            self.state.sink,
            settlement,
        )
        .await;
    }
}
