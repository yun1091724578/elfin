//! Single event-emission outlet (`EventSink`) implementing ADR 0002 D5/D6:
//! - Wraps every event in [`AgentEventEnvelope`] (`v = 1`, strictly monotonic per-run `seq`,
//!   `ts_ms`, `session_id`, `run_id`);
//! - Separates Reliable lifecycle events from Hot `TextDelta` / `ThinkingDelta` / `ToolCallDelta`
//!   streams via **lossless coalescing** when the bounded `mpsc` channel is saturated, flushing
//!   immediately on the first available channel permit (zero stuck buffering, zero dropped
//!   characters, bounded memory, zero extra background tasks);
//! - Delivers any final unsent coalesced delta + the unique terminal event and [`RunResult`] over
//!   dedicated non-blocking `oneshot` channels after closing `mpsc`, guaranteeing BOTH zero
//!   dropped characters AND zero `App::close()` deadlock under slow consumers.

use crate::budget::BudgetGuard;
use crate::policy::RunObserver;
use crate::session::Clock;
use corin::core::Ctx;
use elfin_ir::{
    AgentEvent, AgentEventEnvelope, AssistantMessageEvent, RunResult, AGENT_EVENT_SCHEMA_VERSION,
};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// Upper bound on a single coalesced hot delta buffer (1 MiB) before applying backpressure.
const MAX_COALESCED_DELTA_BYTES: usize = 1024 * 1024;
/// Bounded per-event timeout for notifying non-terminal read-only observers so a slow Corin
/// listener never backpressures the upstream provider stream.
const NON_TERMINAL_OBSERVER_TIMEOUT: Duration = Duration::from_millis(100);
/// Bounded timeout for notifying read-only observers on terminal run settlement so a slow/hung
/// Corin listener can never deadlock `App::close()` or `engine.cancel()`.
const TERMINAL_OBSERVER_TIMEOUT: Duration = Duration::from_millis(250);

/// Non-blocking terminal delivery bundle carrying an optional final coalesced hot delta (when
/// `mpsc` remained full at run end) followed by the unique terminal `Run*` envelope.
pub(crate) struct TerminalEventBundle {
    pub(crate) flushed_delta: Option<AgentEventEnvelope>,
    pub(crate) terminal: AgentEventEnvelope,
}

pub(crate) struct TerminalDelivery {
    terminal_event_tx: Option<oneshot::Sender<TerminalEventBundle>>,
    bundle: TerminalEventBundle,
    terminal_result_tx: Option<oneshot::Sender<RunResult>>,
    result: RunResult,
}

impl TerminalDelivery {
    pub(crate) fn deliver(self) {
        if let Some(tx) = self.terminal_event_tx {
            let _ = tx.send(self.bundle);
        }
        if let Some(tx) = self.terminal_result_tx {
            let _ = tx.send(self.result);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaKind {
    Text,
    Thinking,
    ToolCall,
}

struct PendingDelta {
    turn: u32,
    content_index: usize,
    kind: DeltaKind,
    buffer: String,
    partial_arguments: Option<Value>,
}

impl PendingDelta {
    fn into_event(self) -> AgentEvent {
        let event = match self.kind {
            DeltaKind::Text => AssistantMessageEvent::TextDelta {
                content_index: self.content_index,
                delta: self.buffer,
            },
            DeltaKind::Thinking => AssistantMessageEvent::ThinkingDelta {
                content_index: self.content_index,
                delta: self.buffer,
            },
            DeltaKind::ToolCall => AssistantMessageEvent::ToolCallDelta {
                content_index: self.content_index,
                delta: self.buffer,
                partial_arguments: self.partial_arguments,
            },
        };
        AgentEvent::ModelEvent {
            turn: self.turn,
            event,
        }
    }
}

/// Owned per-run event sink tracking sequence numbers, hot-delta coalescing, read-only
/// observation fan-out, and guaranteed non-blocking, lossless terminal delivery.
pub(crate) struct EventSink {
    session_id: String,
    run_id: String,
    clock: Arc<dyn Clock>,
    ctx: Option<Ctx>,
    observers: Vec<Arc<dyn RunObserver>>,
    event_tx: Option<mpsc::Sender<AgentEventEnvelope>>,
    terminal_event_tx: Option<oneshot::Sender<TerminalEventBundle>>,
    terminal_result_tx: Option<oneshot::Sender<RunResult>>,
    next_seq: u64,
    first_seq: u64,
    pending_delta: Option<PendingDelta>,
}

impl EventSink {
    pub(crate) fn new(
        session_id: String,
        run_id: String,
        clock: Arc<dyn Clock>,
        event_tx: mpsc::Sender<AgentEventEnvelope>,
        terminal_event_tx: oneshot::Sender<TerminalEventBundle>,
        terminal_result_tx: oneshot::Sender<RunResult>,
    ) -> Self {
        Self {
            session_id,
            run_id,
            clock,
            ctx: None,
            observers: Vec::new(),
            event_tx: Some(event_tx),
            terminal_event_tx: Some(terminal_event_tx),
            terminal_result_tx: Some(terminal_result_tx),
            next_seq: 1,
            first_seq: 0,
            pending_delta: None,
        }
    }

    pub(crate) fn with_observers(mut self, ctx: Ctx, observers: Vec<Arc<dyn RunObserver>>) -> Self {
        self.ctx = Some(ctx);
        self.observers = observers;
        self
    }

    /// Emit a non-terminal [`AgentEvent`].
    ///
    /// - Hot `TextDelta` / `ThinkingDelta` / `ToolCallDelta` events coalesce losslessly while
    ///   `mpsc` is full and flush immediately as soon as any permit becomes available.
    /// - Reliable lifecycle events flush any buffered delta first, wait on the bounded channel
    ///   raced against `budget` (cancel + wall deadline), and notify read-only observers within a
    ///   bounded timeout.
    pub(crate) async fn emit_hook_records(
        &mut self,
        records: Vec<elfin_ir::HookExecutionRecord>,
        budget: &BudgetGuard,
    ) {
        for rec in records {
            self.emit(
                AgentEvent::HookExecuted {
                    event: rec.event,
                    scope: rec.scope,
                    id: rec.id,
                    status: rec.status,
                    elapsed_ms: rec.elapsed_ms,
                    exit_code: rec.exit_code,
                    summary: rec.summary,
                },
                budget,
            )
            .await;
        }
    }

    pub(crate) async fn emit(&mut self, event: AgentEvent, budget: &BudgetGuard) {
        if let Some((turn, content_index, kind, delta, partial_arguments)) =
            extract_hot_delta(&event)
        {
            self.emit_hot_delta(turn, content_index, kind, delta, partial_arguments, budget)
                .await;
            return;
        }
        self.flush_pending_delta(budget).await;
        if self.event_tx.as_ref().is_none_or(|tx| tx.is_closed()) && self.observers.is_empty() {
            return;
        }
        if matches!(event, AgentEvent::ToolCallOutputDelta { .. }) {
            let has_delta_observer = self.observers.iter().any(|o| o.wants_tool_deltas());
            let permit = self
                .event_tx
                .as_ref()
                .and_then(|tx| tx.clone().try_reserve_owned().ok());
            if permit.is_none() && !has_delta_observer {
                return;
            }
            let env = self.wrap(event);
            if has_delta_observer {
                self.notify_observers(&env, budget).await;
            }
            if let Some(p) = permit {
                p.send(env);
            }
            return;
        }
        let env = self.wrap(event);
        self.notify_observers(&env, budget).await;
        self.send_reliable(env, budget).await;
    }

    /// Flush any remaining coalesced hot delta, close `mpsc`, and notify read-only observers
    /// within a bounded timeout, returning a [`TerminalDelivery`] so the caller can release
    /// `SessionRunGuard` BEFORE waking downstream consumers via `deliver()`.
    pub(crate) async fn prepare_terminal_and_notify_observers(
        mut self,
        mut result: RunResult,
        build_terminal_event: impl FnOnce(RunResult) -> AgentEvent,
    ) -> TerminalDelivery {
        let mut overflow_flushed_delta: Option<AgentEventEnvelope> = None;
        if let Some(pending) = self.pending_delta.take() {
            let permit = self
                .event_tx
                .as_ref()
                .and_then(|tx| tx.clone().try_reserve_owned().ok());
            if let Some(permit) = permit {
                let env = self.wrap(pending.into_event());
                self.notify_terminal_observers(&env).await;
                permit.send(env);
            } else if self.event_tx.as_ref().is_some_and(|tx| !tx.is_closed()) {
                // Channel is full (slow consumer), NOT closed: carry the coalesced delta
                // losslessly via the non-blocking terminal `oneshot` bundle right before the
                // terminal event so zero characters are ever dropped and `finish()` never blocks.
                let env = self.wrap(pending.into_event());
                self.notify_terminal_observers(&env).await;
                overflow_flushed_delta = Some(env);
            } else if self.observers.iter().any(|o| o.wants_model_events()) {
                let env = self.wrap(pending.into_event());
                self.notify_terminal_observers(&env).await;
            }
        }

        let terminal_seq = self.alloc_seq();
        result.event_seq_start = if self.first_seq == 0 {
            terminal_seq
        } else {
            self.first_seq
        };
        result.event_seq_end = terminal_seq;

        let terminal_event = build_terminal_event(result.clone());
        let terminal_envelope = AgentEventEnvelope {
            v: AGENT_EVENT_SCHEMA_VERSION,
            seq: terminal_seq,
            ts_ms: self.clock.now_ms(),
            session_id: self.session_id.clone(),
            run_id: self.run_id.clone(),
            event: terminal_event,
        };

        // Close non-terminal event stream BEFORE terminal delivery.
        drop(self.event_tx.take());

        // Notify read-only observers within a bounded timeout so fast listeners observe
        // deterministically before `run()` returns, while hung listeners can never deadlock
        // `App::close()` or cancellation.
        self.notify_terminal_observers(&terminal_envelope).await;

        TerminalDelivery {
            terminal_event_tx: self.terminal_event_tx.take(),
            bundle: TerminalEventBundle {
                flushed_delta: overflow_flushed_delta,
                terminal: terminal_envelope,
            },
            terminal_result_tx: self.terminal_result_tx.take(),
            result,
        }
    }

    #[cfg(test)]
    pub(crate) async fn finish(
        self,
        result: RunResult,
        build_terminal_event: impl FnOnce(RunResult) -> AgentEvent,
    ) {
        self.prepare_terminal_and_notify_observers(result, build_terminal_event)
            .await
            .deliver();
    }

    async fn emit_hot_delta(
        &mut self,
        turn: u32,
        content_index: usize,
        kind: DeltaKind,
        delta: String,
        partial_arguments: Option<Value>,
        budget: &BudgetGuard,
    ) {
        let tx_closed = self.event_tx.as_ref().is_none_or(|tx| tx.is_closed());
        if tx_closed && self.observers.is_empty() {
            return;
        }
        if tx_closed {
            if !self.observers.iter().any(|o| o.wants_model_events()) {
                return;
            }
            self.flush_pending_delta(budget).await;
            let env = self.wrap(
                PendingDelta {
                    turn,
                    content_index,
                    kind,
                    buffer: delta,
                    partial_arguments,
                }
                .into_event(),
            );
            self.notify_observers(&env, budget).await;
            return;
        }

        // If we already have a buffered delta for a different block/turn, flush it first.
        if let Some(pending) = self.pending_delta.as_ref() {
            if pending.turn != turn
                || pending.content_index != content_index
                || pending.kind != kind
            {
                self.flush_pending_delta(budget).await;
            }
        }

        // Merge into pending buffer first (preserving exact order even when draining after backpressure).
        let hit_cap = match self.pending_delta.as_mut() {
            Some(pending) => {
                pending.buffer.push_str(&delta);
                if partial_arguments.is_some() {
                    pending.partial_arguments = partial_arguments;
                }
                pending.buffer.len() >= MAX_COALESCED_DELTA_BYTES
            }
            None => {
                let len = delta.len();
                self.pending_delta = Some(PendingDelta {
                    turn,
                    content_index,
                    kind,
                    buffer: delta,
                    partial_arguments,
                });
                len >= MAX_COALESCED_DELTA_BYTES
            }
        };

        // Always try non-blocking send immediately: as soon as the consumer drains even 1 slot,
        // the entire coalesced delta flushes right away instead of staying stuck until block end!
        let permit = self
            .event_tx
            .as_ref()
            .and_then(|tx| tx.clone().try_reserve_owned().ok());
        if let Some(permit) = permit {
            if let Some(pending) = self.pending_delta.take() {
                let env = self.wrap(pending.into_event());
                self.notify_observers(&env, budget).await;
                permit.send(env);
            }
            return;
        }

        if hit_cap {
            self.flush_pending_delta(budget).await;
        }
    }

    async fn flush_pending_delta(&mut self, budget: &BudgetGuard) {
        if let Some(pending) = self.pending_delta.take() {
            let env = self.wrap(pending.into_event());
            self.notify_observers(&env, budget).await;
            self.send_reliable(env, budget).await;
        }
    }

    async fn notify_terminal_observers(&self, env: &AgentEventEnvelope) {
        let Some(ctx) = self.ctx.as_ref() else {
            return;
        };
        if self.observers.is_empty() {
            return;
        }
        let is_model_event = matches!(env.event, AgentEvent::ModelEvent { .. });
        for (idx, obs) in self.observers.iter().enumerate() {
            if is_model_event && !obs.wants_model_events() {
                continue;
            }
            if tokio::time::timeout(TERMINAL_OBSERVER_TIMEOUT, obs.on_event(ctx, env))
                .await
                .is_err()
            {
                ctx.log(
                    corin::core::Level::Warn,
                    &format!(
                        "observer[{idx}] timed out after {}ms during terminal settlement (session_id={}, run_id={}, seq={})",
                        TERMINAL_OBSERVER_TIMEOUT.as_millis(),
                        env.session_id,
                        env.run_id,
                        env.seq,
                    ),
                );
            }
        }
    }

    async fn notify_observers(&self, env: &AgentEventEnvelope, budget: &BudgetGuard) {
        let Some(ctx) = self.ctx.as_ref() else {
            return;
        };
        if self.observers.is_empty() {
            return;
        }
        let allow_on_abort = matches!(
            env.event,
            AgentEvent::ToolCallFinished { .. } | AgentEvent::TurnWithdrawn { .. }
        );
        if budget.is_aborted() && !allow_on_abort {
            return;
        }
        let is_model_event = matches!(env.event, AgentEvent::ModelEvent { .. });
        let is_tool_delta = matches!(env.event, AgentEvent::ToolCallOutputDelta { .. });
        for (idx, obs) in self.observers.iter().enumerate() {
            if (is_model_event && !obs.wants_model_events())
                || (is_tool_delta && !obs.wants_tool_deltas())
            {
                continue;
            }
            if allow_on_abort {
                if tokio::time::timeout(NON_TERMINAL_OBSERVER_TIMEOUT, obs.on_event(ctx, env))
                    .await
                    .is_err()
                {
                    ctx.log(
                        corin::core::Level::Warn,
                        &format!(
                            "observer[{idx}] timed out after {}ms on tool_finished event (session_id={}, run_id={}, seq={})",
                            NON_TERMINAL_OBSERVER_TIMEOUT.as_millis(),
                            env.session_id,
                            env.run_id,
                            env.seq,
                        ),
                    );
                }
            } else {
                tokio::select! {
                    biased;
                    _ = budget.cancelled() => return,
                    _ = budget.wait_wall_deadline() => return,
                    res = tokio::time::timeout(NON_TERMINAL_OBSERVER_TIMEOUT, obs.on_event(ctx, env)) => {
                        if res.is_err() {
                            ctx.log(
                                corin::core::Level::Warn,
                                &format!(
                                    "observer[{idx}] timed out after {}ms on non-terminal event (session_id={}, run_id={}, seq={})",
                                    NON_TERMINAL_OBSERVER_TIMEOUT.as_millis(),
                                    env.session_id,
                                    env.run_id,
                                    env.seq,
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    async fn send_reliable(&self, envelope: AgentEventEnvelope, budget: &BudgetGuard) {
        let Some(tx) = self.event_tx.as_ref() else {
            return;
        };
        if budget.is_aborted() {
            let _ = tx.try_send(envelope);
            return;
        }
        tokio::select! {
            biased;
            _ = budget.cancelled() => {
                let _ = tx.try_send(envelope);
            }
            _ = budget.wait_wall_deadline() => {
                let _ = tx.try_send(envelope);
            }
            permit = tx.reserve() => {
                if let Ok(permit) = permit {
                    permit.send(envelope);
                }
            }
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.first_seq == 0 {
            self.first_seq = seq;
        }
        seq
    }

    fn wrap(&mut self, event: AgentEvent) -> AgentEventEnvelope {
        let seq = self.alloc_seq();
        AgentEventEnvelope {
            v: AGENT_EVENT_SCHEMA_VERSION,
            seq,
            ts_ms: self.clock.now_ms(),
            session_id: self.session_id.clone(),
            run_id: self.run_id.clone(),
            event,
        }
    }
}

fn extract_hot_delta(event: &AgentEvent) -> Option<(u32, usize, DeltaKind, String, Option<Value>)> {
    match event {
        AgentEvent::ModelEvent {
            turn,
            event:
                AssistantMessageEvent::TextDelta {
                    content_index,
                    delta,
                },
        } => Some((*turn, *content_index, DeltaKind::Text, delta.clone(), None)),
        AgentEvent::ModelEvent {
            turn,
            event:
                AssistantMessageEvent::ThinkingDelta {
                    content_index,
                    delta,
                },
        } => Some((
            *turn,
            *content_index,
            DeltaKind::Thinking,
            delta.clone(),
            None,
        )),
        AgentEvent::ModelEvent {
            turn,
            event:
                AssistantMessageEvent::ToolCallDelta {
                    content_index,
                    delta,
                    partial_arguments,
                },
        } => Some((
            *turn,
            *content_index,
            DeltaKind::ToolCall,
            delta.clone(),
            partial_arguments.clone(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Clock;
    use corin::core::CancelToken;
    use elfin_ir::{RunStatus, StopReason, TurnBudget, Usage};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct SeqClock(AtomicU64);
    impl Clock for SeqClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(1, Ordering::Relaxed)
        }
    }

    fn sample_result(session_id: &str, run_id: &str) -> RunResult {
        RunResult {
            session_id: session_id.to_string(),
            run_id: run_id.to_string(),
            client_run_id: None,
            parent_run_id: None,
            status: RunStatus::Completed,
            stop_reason: Some(StopReason::Stop),
            budget_reason: None,
            error: None,
            final_message: None,
            turns: 1,
            tool_calls: 0,
            usage: Usage::default(),
            unconsumed_steers: Vec::new(),
            event_seq_start: 0,
            event_seq_end: 0,
        }
    }

    #[tokio::test]
    async fn event_sink_coalesces_hot_deltas_losslessly_with_monotonic_seq() {
        let (tx, mut rx) = mpsc::channel(2);
        let (term_ev_tx, term_ev_rx) = oneshot::channel();
        let (term_res_tx, term_res_rx) = oneshot::channel();
        let budget = BudgetGuard::new(
            TurnBudget::default(),
            CancelToken::new(),
            None,
            crate::budget::SoftBudgetConfig::default(),
        );
        let mut sink = EventSink::new(
            "sess-1".to_string(),
            "run-1".to_string(),
            Arc::new(SeqClock(AtomicU64::new(100))),
            tx,
            term_ev_tx,
            term_res_tx,
        );

        sink.emit(
            AgentEvent::RunStarted {
                session_id: "sess-1".to_string(),
                run_id: "run-1".to_string(),
                client_run_id: None,
                parent_run_id: None,
            },
            &budget,
        )
        .await;
        sink.emit(AgentEvent::TurnStarted { turn: 1 }, &budget)
            .await;

        for i in 0..50 {
            sink.emit(
                AgentEvent::ModelEvent {
                    turn: 1,
                    event: AssistantMessageEvent::TextDelta {
                        content_index: 0,
                        delta: format!("{i},"),
                    },
                },
                &budget,
            )
            .await;
        }

        let e1 = rx.recv().await.unwrap();
        let e2 = rx.recv().await.unwrap();
        assert_eq!((e1.v, e1.seq), (1, 1));
        assert_eq!((e2.v, e2.seq), (1, 2));

        sink.finish(sample_result("sess-1", "run-1"), |r| {
            AgentEvent::RunCompleted { result: r }
        })
        .await;

        let e3 = rx.recv().await.unwrap();
        assert!(rx.recv().await.is_none());
        let bundle = term_ev_rx.await.unwrap();
        assert!(bundle.flushed_delta.is_none());
        let term = bundle.terminal;
        let final_res = term_res_rx.await.unwrap();

        assert_eq!(e3.seq, 3);
        assert_eq!(term.seq, 4);
        assert_eq!((final_res.event_seq_start, final_res.event_seq_end), (1, 4));
        assert_eq!(term.session_id, "sess-1");
        assert_eq!(term.run_id, "run-1");

        let expected: String = (0..50).map(|i| format!("{i},")).collect();
        match e3.event {
            AgentEvent::ModelEvent {
                turn: 1,
                event:
                    AssistantMessageEvent::TextDelta {
                        content_index: 0,
                        delta,
                    },
            } => assert_eq!(delta, expected, "all 50 deltas must coalesce losslessly"),
            other => panic!("expected coalesced TextDelta, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn event_sink_unblocks_coalesced_delta_immediately_after_channel_drains() {
        let (tx, mut rx) = mpsc::channel(1);
        let (term_ev_tx, _term_ev_rx) = oneshot::channel();
        let (term_res_tx, _term_res_rx) = oneshot::channel();
        let budget = BudgetGuard::new(
            TurnBudget::default(),
            CancelToken::new(),
            None,
            crate::budget::SoftBudgetConfig::default(),
        );
        let mut sink = EventSink::new(
            "s-drain".to_string(),
            "r-drain".to_string(),
            Arc::new(SeqClock(AtomicU64::new(1))),
            tx,
            term_ev_tx,
            term_res_tx,
        );

        sink.emit(AgentEvent::TurnStarted { turn: 1 }, &budget)
            .await;
        sink.emit(
            AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "hel".to_string(),
                },
            },
            &budget,
        )
        .await;

        let first = rx.recv().await.unwrap();
        assert_eq!(first.seq, 1);

        sink.emit(
            AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "lo".to_string(),
                },
            },
            &budget,
        )
        .await;

        let flushed = rx
            .try_recv()
            .expect("pending_delta must flush immediately once channel has capacity");
        match flushed.event {
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } => assert_eq!(delta, "hello"),
            other => panic!("expected flushed TextDelta, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn event_sink_finish_preserves_pending_delta_losslessly_even_when_channel_is_full() {
        let (tx, mut rx) = mpsc::channel(1);
        let (term_ev_tx, term_ev_rx) = oneshot::channel();
        let (term_res_tx, term_res_rx) = oneshot::channel();
        let budget = BudgetGuard::new(
            TurnBudget::default(),
            CancelToken::new(),
            None,
            crate::budget::SoftBudgetConfig::default(),
        );
        let mut sink = EventSink::new(
            "s-full".to_string(),
            "r-full".to_string(),
            Arc::new(SeqClock(AtomicU64::new(1))),
            tx,
            term_ev_tx,
            term_res_tx,
        );

        sink.emit(AgentEvent::TurnStarted { turn: 1 }, &budget)
            .await;
        sink.emit(
            AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "never-drop-me".to_string(),
                },
            },
            &budget,
        )
        .await;

        // Deliberately DO NOT drain `rx`: channel stays full during `finish()`!
        sink.finish(sample_result("s-full", "r-full"), |r| {
            AgentEvent::RunCompleted { result: r }
        })
        .await;

        let e1 = rx.recv().await.unwrap();
        assert_eq!(e1.seq, 1);
        assert!(rx.recv().await.is_none());

        let bundle = term_ev_rx.await.unwrap();
        let flushed = bundle
            .flushed_delta
            .expect("full-channel finish must preserve pending delta in terminal bundle");
        assert_eq!(flushed.seq, 2);
        match flushed.event {
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } => assert_eq!(delta, "never-drop-me"),
            other => panic!("expected preserved TextDelta, got {other:?}"),
        }
        assert_eq!(bundle.terminal.seq, 3);
        let res = term_res_rx.await.unwrap();
        assert_eq!((res.event_seq_start, res.event_seq_end), (1, 3));
    }

    #[tokio::test]
    async fn event_sink_coalesces_tool_call_deltas_without_blocking() {
        let (tx, mut rx) = mpsc::channel(1);
        let (term_ev_tx, _term_ev_rx) = oneshot::channel();
        let (term_res_tx, _term_res_rx) = oneshot::channel();
        let budget = BudgetGuard::new(
            TurnBudget::default(),
            CancelToken::new(),
            None,
            crate::budget::SoftBudgetConfig::default(),
        );
        let mut sink = EventSink::new(
            "s-tc".to_string(),
            "r-tc".to_string(),
            Arc::new(SeqClock(AtomicU64::new(1))),
            tx,
            term_ev_tx,
            term_res_tx,
        );
        sink.emit(AgentEvent::TurnStarted { turn: 1 }, &budget)
            .await;

        tokio::time::timeout(Duration::from_millis(200), async {
            for i in 0..30 {
                sink.emit(
                    AgentEvent::ModelEvent {
                        turn: 1,
                        event: AssistantMessageEvent::ToolCallDelta {
                            content_index: 0,
                            delta: format!("{i}"),
                            partial_arguments: Some(serde_json::json!({ "step": i })),
                        },
                    },
                    &budget,
                )
                .await;
            }
        })
        .await
        .expect("ToolCallDelta must coalesce on hot path without blocking full channel");

        let _ = rx.recv().await.unwrap();
        sink.emit(
            AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::ToolCallDelta {
                    content_index: 0,
                    delta: "!".to_string(),
                    partial_arguments: Some(serde_json::json!({ "step": 30 })),
                },
            },
            &budget,
        )
        .await;
        let coalesced = rx.try_recv().expect("coalesced ToolCallDelta must flush");
        match coalesced.event {
            AgentEvent::ModelEvent {
                event:
                    AssistantMessageEvent::ToolCallDelta {
                        delta,
                        partial_arguments,
                        ..
                    },
                ..
            } => {
                let mut expected: String = (0..30).map(|i| i.to_string()).collect();
                expected.push('!');
                assert_eq!(delta, expected);
                assert_eq!(partial_arguments, Some(serde_json::json!({ "step": 30 })));
            }
            other => panic!("expected coalesced ToolCallDelta, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn event_sink_delivers_hot_deltas_to_observers_even_when_event_tx_closed() {
        struct RecordingObserver {
            deltas: corin::core::sync::Mutex<Vec<String>>,
        }
        impl RunObserver for RecordingObserver {
            fn wants_model_events(&self) -> bool {
                true
            }
            fn on_event<'a>(
                &'a self,
                _ctx: &'a Ctx,
                envelope: &'a AgentEventEnvelope,
            ) -> corin::core::BoxFuture<()> {
                if let AgentEvent::ModelEvent {
                    event: AssistantMessageEvent::TextDelta { delta, .. },
                    ..
                } = &envelope.event
                {
                    self.deltas.lock().push(delta.clone());
                }
                Box::pin(async {})
            }
        }

        let app = corin::core::App::new();
        let (tx, rx) = mpsc::channel(4);
        drop(rx); // Close channel before emitting any hot deltas!
        let (term_ev_tx, _term_ev_rx) = oneshot::channel();
        let (term_res_tx, _term_res_rx) = oneshot::channel();
        let budget = BudgetGuard::new(
            TurnBudget::default(),
            CancelToken::new(),
            None,
            crate::budget::SoftBudgetConfig::default(),
        );
        let obs = Arc::new(RecordingObserver {
            deltas: corin::core::sync::Mutex::new(Vec::new()),
        });
        let mut sink = EventSink::new(
            "s-obs".to_string(),
            "r-obs".to_string(),
            Arc::new(SeqClock(AtomicU64::new(1))),
            tx,
            term_ev_tx,
            term_res_tx,
        )
        .with_observers(
            app.root.clone(),
            vec![Arc::clone(&obs) as Arc<dyn RunObserver>],
        );

        sink.emit(
            AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "hello ".to_string(),
                },
            },
            &budget,
        )
        .await;
        sink.emit(
            AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "observer".to_string(),
                },
            },
            &budget,
        )
        .await;

        assert_eq!(
            obs.deltas.lock().as_slice(),
            &["hello ".to_string(), "observer".to_string()]
        );
        app.close().await;
    }
}
