//! Core ReAct run state machine decomposed by single responsibility (ADR 0002 §3):
//! - [`budget`]: single source of truth for cancel, wall deadline, turn/tool budgets;
//! - [`route`]: pure 8 × 3 `StopReason × ToolCallShape` routing & `tool_call_id` canonicalization;
//! - [`turn`]: single-turn context assembly, `provider@1::stream` execution & routing;
//! - [`tool_phase`]: barrier-partitioned, fiber-scoped tool dispatch & three-state settlement;
//! - [`journal`]: single history write outlet with O(delta) CAS persistence;
//! - [`settle`]: single non-blocking terminal settlement exit.

pub(crate) mod budget;
mod journal;
pub(crate) mod route;
mod settle;
mod tool_phase;
mod turn;

pub use turn::PROVIDER_SERVICE_KEY;

use crate::error::EngineError;
use crate::event::EventSink;
use crate::policy::EnginePolicies;
use crate::run::budget::BudgetGuard;
use crate::run::journal::SessionJournal;
use crate::run::settle::{settle_run, RunCounters, Settlement};
use crate::run::tool_phase::{ToolPhaseConfig, ToolPhaseContext};
use crate::run::turn::{run_one_turn, run_with_correlation};
use crate::session::{Clock, SessionCoordinator, SessionRunGuard, SessionStore};
use crate::tools::{snapshot_tool_catalog, FrozenToolCatalog};
use cordis::core::{CancelToken, Ctx};
use cordis_agent_ir::{
    AgentEvent, AgentEventEnvelope, BudgetExceededReason, RunResult, ToolChoice, TurnBudget, Usage,
    UserContent, WireStreamOptions,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

/// Immutable, frozen execution plan for a single run (ADR 0001 §2 Decision 1).
pub(crate) struct FrozenRunPlan {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) initial_input: Vec<UserContent>,
    pub(crate) resume: bool,
    pub(crate) model_alias: Option<String>,
    pub(crate) requested_system_prompt: Option<String>,
    pub(crate) default_system_prompt: Option<String>,
    pub(crate) tool_choice: Option<ToolChoice>,
    pub(crate) provider_options: WireStreamOptions,
    pub(crate) correlation_id: Option<String>,
    pub(crate) budget: TurnBudget,
    pub(crate) tool_timeout: Option<Duration>,
    pub(crate) cancel_grace: Duration,
    pub(crate) max_parallel_tools: usize,
    pub(crate) max_tool_output_bytes: usize,
    pub(crate) max_turn_tool_output_bytes: usize,
    pub(crate) max_tool_image_bytes: usize,
}

pub(crate) struct LoopRuntime {
    pub(crate) ctx: Ctx,
    pub(crate) store: Arc<dyn SessionStore>,
    pub(crate) coordinator: Arc<SessionCoordinator>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) policies: EnginePolicies,
    pub(crate) cancel: CancelToken,
    pub(crate) event_tx: mpsc::Sender<AgentEventEnvelope>,
    pub(crate) terminal_event_tx: oneshot::Sender<AgentEventEnvelope>,
    pub(crate) terminal_result_tx: oneshot::Sender<RunResult>,
}

pub(crate) struct RunState {
    pub(crate) budget: BudgetGuard,
    pub(crate) journal: SessionJournal,
    pub(crate) sink: EventSink,
    pub(crate) cumulative_usage: Usage,
    pub(crate) compaction_level: u32,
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
            budget: BudgetGuard::new(plan.budget, rt.cancel, wall_deadline),
            journal: SessionJournal::new(
                plan.session_id.clone(),
                rt.store,
                Arc::clone(&rt.coordinator),
            ),
            sink,
            cumulative_usage: Usage::default(),
            compaction_level: 0,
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
            )
            .await
        {
            return self.fail(err).await;
        }

        if self.plan.resume
            && self.plan.initial_input.is_empty()
            && self.state.journal.messages().is_empty()
        {
            let err = EngineError::bad_request("cannot resume an empty session without input");
            return self.fail(err).await;
        }

        let catalog_res = tokio::select! {
            biased;
            _ = self.state.budget.cancelled() => {
                return self.finish(Settlement::cancelled(None, None)).await;
            }
            _ = self.state.budget.wait_wall_deadline() => {
                return self
                    .finish(Settlement::budget_exceeded(BudgetExceededReason::WallTime, None))
                    .await;
            }
            res = run_with_correlation(
                self.plan.correlation_id.as_deref(),
                snapshot_tool_catalog(&self.ctx, self.state.budget.cancel_token()),
            ) => res,
        };
        match catalog_res {
            Ok(cat) => self.catalog = cat,
            Err(err) => return self.fail(err).await,
        }

        if !self.plan.initial_input.is_empty() {
            self.state
                .journal
                .stage_user_input(self.plan.initial_input.clone(), self.clock.now_ms());
        }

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

            let env = ToolPhaseContext {
                ctx: &self.ctx,
                catalog: &self.catalog,
                coordinator: &self.coordinator,
                clock: &self.clock,
                policies: &self.policies,
                cfg: ToolPhaseConfig::from_plan(&self.plan),
            };
            let directive = run_one_turn(&self.plan, &env, &mut self.guard, &mut self.state).await;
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
        let failed_steers = self.state.journal.take_failed_steers();
        let counters = RunCounters {
            session_id: self.plan.session_id,
            run_id: self.plan.run_id,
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
