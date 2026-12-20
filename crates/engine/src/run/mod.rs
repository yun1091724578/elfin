//! Core ReAct run state machine decomposed by single responsibility (ADR 0002 §3):
//! `route`, `journal`, `settle`, `state`, `tool_phase`, `turn`.

mod accumulator;
mod cache_telemetry;
mod journal;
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
        let state = RunState {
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
            active_model_key: None,
            cached_request_fingerprint: None,
            strip_images: false,
            strip_reasoning: false,
            usage_checkpoint: None,
            cache_telemetry: cache_telemetry::PromptCacheTelemetry::default(),
            consecutive_thinking_truncations: 0,
            pending_thinking_truncation_hint: None,
        };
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
        if !self.plan.initial_input.is_empty() {
            self.state
                .journal
                .stage_user_input(self.plan.initial_input.clone(), self.clock.now_ms());
        }

        let mut env = ToolPhaseContext {
            ctx: &self.ctx,
            catalog: &self.catalog,
            coordinator: &self.coordinator,
            clock: &self.clock,
            policies: &self.policies,
            cfg: ToolPhaseConfig::from_plan(&self.plan),
        };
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

            let directive =
                run_one_turn(&self.plan, &mut env, &mut self.guard, &mut self.state).await;
            let last = self.state.journal.last_committed_assistant();
            if let Some(settlement) = Settlement::from_directive(directive, last) {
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
