//! Read-only observation plane ([`RunObserver`]) & built-in [`CorinEventObserver`] bridging
//! engine lifecycle events onto Corin `Ctx::emit` (ADR 0002 D1: observations use `ctx.emit`;
//! decisions stay on in-process traits).

use corin::core::{BoxFuture, Ctx, Dyn};
use elfin_ir::{AgentEvent, AgentEventEnvelope};
use std::sync::Arc;

pub const EVENT_AGENT_ANY: &str = "agent/event";
pub const EVENT_AGENT_RUN_STARTED: &str = "agent/run_started";
pub const EVENT_AGENT_TURN_STARTED: &str = "agent/turn_started";
pub const EVENT_AGENT_MODEL_EVENT: &str = "agent/model_event";
pub const EVENT_AGENT_TOOL_STARTED: &str = "agent/tool_started";
pub const EVENT_AGENT_TOOL_DELTA: &str = "agent/tool_delta";
pub const EVENT_AGENT_TOOL_FINISHED: &str = "agent/tool_finished";
pub const EVENT_AGENT_STEER_APPLIED: &str = "agent/steer_applied";
pub const EVENT_AGENT_CONTEXT_COMPACTED: &str = "agent/context_compacted";
pub const EVENT_AGENT_CONTEXT_OVERFLOW_RETRY: &str = "agent/context_overflow_retry";
pub const EVENT_AGENT_PROMPT_CACHE_MISS: &str = "agent/prompt_cache_miss";
pub const EVENT_AGENT_COMPACTION_THRASH: &str = "agent/compaction_thrash";
pub const EVENT_AGENT_HOOK_EXECUTED: &str = "agent/hook_executed";
pub const EVENT_AGENT_TURN_WITHDRAWN: &str = "agent/turn_withdrawn";
pub const EVENT_AGENT_RUN_FINISHED: &str = "agent/run_finished";

/// Read-only observer invoked whenever the engine emits a lifecycle (or model) event envelope.
///
/// Observers NEVER alter control flow and are always bounded by run cancel/wall-time/terminal
/// settlement timeouts so a slow or hung listener cannot deadlock the engine.
pub trait RunObserver: Send + Sync {
    /// Whether this observer wants to receive hot per-token `AgentEvent::ModelEvent` envelopes.
    /// Defaults to `false` so token streaming incurs zero observer dispatch overhead unless opted in.
    fn wants_model_events(&self) -> bool {
        false
    }

    /// Whether this observer wants to receive live `AgentEvent::ToolCallOutputDelta` envelopes.
    /// Defaults to `false` so incremental tool output incurs zero observer overhead unless opted in.
    fn wants_tool_deltas(&self) -> bool {
        false
    }

    fn on_event<'a>(&'a self, ctx: &'a Ctx, envelope: &'a AgentEventEnvelope) -> BoxFuture<()>;
}

/// Opt-in built-in observer dispatching read-only `agent/*` lifecycle events onto Corin `Ctx::emit`.
///
/// Enable via [`crate::EnginePluginConfig::emit_corin_events`],
/// [`crate::EnginePlugin::with_corin_events`], or [`crate::EnginePlugin::with_observer`].
///
/// - By default skips hot per-token `AgentEvent::ModelEvent` deltas (`include_model_events = false`)
///   so the Corin event bus is never flooded with token-level broadcasts.
/// - Emits both the specific lifecycle topic (e.g. `agent/tool_started`, `agent/run_finished`)
///   and optionally the catch-all `agent/event` topic, passing `Dyn::new(envelope.clone())`.
#[derive(Debug, Clone)]
pub struct CorinEventObserver {
    pub include_model_events: bool,
    pub include_tool_deltas: bool,
    pub emit_wildcard_topic: bool,
}

impl Default for CorinEventObserver {
    fn default() -> Self {
        Self {
            include_model_events: false,
            include_tool_deltas: false,
            emit_wildcard_topic: true,
        }
    }
}

impl CorinEventObserver {
    pub fn with_model_events(mut self, include: bool) -> Self {
        self.include_model_events = include;
        self
    }

    pub fn with_tool_deltas(mut self, include: bool) -> Self {
        self.include_tool_deltas = include;
        self
    }

    pub fn with_wildcard_topic(mut self, emit_wildcard: bool) -> Self {
        self.emit_wildcard_topic = emit_wildcard;
        self
    }
}

impl RunObserver for CorinEventObserver {
    fn wants_model_events(&self) -> bool {
        self.include_model_events
    }

    fn wants_tool_deltas(&self) -> bool {
        self.include_tool_deltas
    }

    fn on_event<'a>(&'a self, ctx: &'a Ctx, envelope: &'a AgentEventEnvelope) -> BoxFuture<()> {
        let specific_topic = match &envelope.event {
            AgentEvent::RunStarted { .. } => Some(EVENT_AGENT_RUN_STARTED),
            AgentEvent::TurnStarted { .. } => Some(EVENT_AGENT_TURN_STARTED),
            AgentEvent::ToolCallStarted { .. } => Some(EVENT_AGENT_TOOL_STARTED),
            AgentEvent::ToolCallOutputDelta { .. } if self.include_tool_deltas => {
                Some(EVENT_AGENT_TOOL_DELTA)
            }
            AgentEvent::ToolCallFinished { .. } => Some(EVENT_AGENT_TOOL_FINISHED),
            AgentEvent::SteerApplied { .. } => Some(EVENT_AGENT_STEER_APPLIED),
            AgentEvent::ContextCompacted { .. } => Some(EVENT_AGENT_CONTEXT_COMPACTED),
            AgentEvent::ContextOverflowRetry { .. } => Some(EVENT_AGENT_CONTEXT_OVERFLOW_RETRY),
            AgentEvent::PromptCacheMiss { .. } => Some(EVENT_AGENT_PROMPT_CACHE_MISS),
            AgentEvent::CompactionThrash { .. } => Some(EVENT_AGENT_COMPACTION_THRASH),
            AgentEvent::HookExecuted { .. } => Some(EVENT_AGENT_HOOK_EXECUTED),
            AgentEvent::TurnWithdrawn { .. } => Some(EVENT_AGENT_TURN_WITHDRAWN),
            AgentEvent::RunCompleted { .. }
            | AgentEvent::RunBudgetExceeded { .. }
            | AgentEvent::RunCancelled { .. }
            | AgentEvent::RunFailed { .. } => Some(EVENT_AGENT_RUN_FINISHED),
            AgentEvent::ModelEvent { .. } if self.include_model_events => {
                Some(EVENT_AGENT_MODEL_EVENT)
            }
            _ => None,
        };

        let Some(topic) = specific_topic else {
            return Box::pin(async {});
        };
        let emit_wildcard = self.emit_wildcard_topic;
        let ctx = ctx.clone();
        let shared = Arc::new(envelope.clone());
        Box::pin(async move {
            ctx.emit(topic, vec![Dyn::shared(Arc::clone(&shared))])
                .await;
            if emit_wildcard {
                ctx.emit(EVENT_AGENT_ANY, vec![Dyn::shared(shared)]).await;
            }
        })
    }
}
