//! Single event-emission outlet (`EventSink`) implementing ADR 0002 D5/D6:
//! - Wraps every event in [`AgentEventEnvelope`] (`v = 1`, strictly monotonic per-run `seq`,
//!   `ts_ms`, `session_id`, `run_id`);
//! - Separates Reliable lifecycle events from Hot text/thinking deltas via **lossless coalescing**
//!   when the bounded `mpsc` channel is saturated (zero dropped characters, bounded memory, zero
//!   extra background tasks);
//! - Delivers the unique terminal event and [`RunResult`] over dedicated non-blocking `oneshot`
//!   channels after closing `mpsc`, guaranteeing zero `App::close()` deadlock under slow consumers.

use crate::policy::RunObserver;
use crate::run::budget::BudgetGuard;
use crate::session::Clock;
use cordis::core::Ctx;
use cordis_agent_ir::{
    AgentEvent, AgentEventEnvelope, AssistantMessageEvent, RunResult, AGENT_EVENT_SCHEMA_VERSION,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// Upper bound on a single coalesced hot delta buffer (1 MiB) before applying backpressure.
const MAX_COALESCED_DELTA_BYTES: usize = 1024 * 1024;
/// Bounded timeout for notifying read-only observers on terminal run settlement so a slow/hung
/// Cordis listener can never deadlock `App::close()` or `engine.cancel()`.
const TERMINAL_OBSERVER_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaKind {
    Text,
    Thinking,
}

struct PendingDelta {
    turn: u32,
    content_index: usize,
    kind: DeltaKind,
    buffer: String,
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
        };
        AgentEvent::ModelEvent {
            turn: self.turn,
            event,
        }
    }
}

/// Owned per-run event sink tracking sequence numbers, hot-delta coalescing, read-only
/// observation fan-out, and guaranteed non-blocking terminal delivery.
pub(crate) struct EventSink {
    session_id: String,
    run_id: String,
    clock: Arc<dyn Clock>,
    ctx: Option<Ctx>,
    observers: Vec<Arc<dyn RunObserver>>,
    event_tx: Option<mpsc::Sender<AgentEventEnvelope>>,
    terminal_event_tx: Option<oneshot::Sender<AgentEventEnvelope>>,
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
        terminal_event_tx: oneshot::Sender<AgentEventEnvelope>,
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
    /// - Hot `TextDelta` / `ThinkingDelta` events try non-blocking delivery first; when the
    ///   channel is full, consecutive deltas for the same `(turn, content_index, kind)` are
    ///   **losslessly coalesced** in memory up to [`MAX_COALESCED_DELTA_BYTES`] so a slow UI
    ///   consumer neither stalls the upstream stream nor loses a single character.
    /// - Reliable lifecycle events flush any buffered delta first, wait on the bounded channel
    ///   raced against `budget` (cancel + wall deadline), and notify read-only observers.
    pub(crate) async fn emit(&mut self, event: AgentEvent, budget: &BudgetGuard) {
        if let Some((turn, content_index, kind, delta)) = extract_hot_delta(&event) {
            self.emit_hot_delta(turn, content_index, kind, delta, budget)
                .await;
            return;
        }
        self.flush_pending_delta(budget).await;
        let env = self.wrap(event);
        self.notify_observers(&env, budget).await;
        self.send_reliable(env, budget).await;
    }

    /// Reserve the terminal event sequence range `(event_seq_start, event_seq_end)`, notify
    /// read-only observers within a bounded timeout, and deliver the final `AgentEventEnvelope`
    /// and `RunResult` on dedicated non-blocking `oneshot` channels after closing `mpsc`.
    pub(crate) async fn finish(
        mut self,
        mut result: RunResult,
        build_terminal_event: impl FnOnce(RunResult) -> AgentEvent,
    ) {
        // Best-effort flush any pending coalesced delta into the mpsc before closing it.
        // Use `try_reserve_owned()` so we never burn a `seq` number if the channel is already
        // saturated or closed on abort.
        if let Some(pending) = self.pending_delta.take() {
            let permit = self
                .event_tx
                .as_ref()
                .and_then(|tx| tx.clone().try_reserve_owned().ok());
            if let Some(permit) = permit {
                let env = self.wrap(pending.into_event());
                permit.send(env);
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

        // Notify read-only observers (e.g. Cordis `ctx.emit("agent/run_finished", ...)`) within a
        // bounded timeout so fast listeners observe deterministically before `run()` returns,
        // while hung listeners can never deadlock `App::close()` or cancellation.
        if let Some(ctx) = self.ctx.as_ref() {
            if !self.observers.is_empty() {
                let obs_fut = async {
                    for obs in &self.observers {
                        obs.on_event(ctx, &terminal_envelope).await;
                    }
                };
                let _ = tokio::time::timeout(TERMINAL_OBSERVER_TIMEOUT, obs_fut).await;
            }
        }

        if let Some(tx) = self.terminal_event_tx.take() {
            let _ = tx.send(terminal_envelope);
        }
        if let Some(tx) = self.terminal_result_tx.take() {
            let _ = tx.send(result);
        }
    }

    async fn emit_hot_delta(
        &mut self,
        turn: u32,
        content_index: usize,
        kind: DeltaKind,
        delta: String,
        budget: &BudgetGuard,
    ) {
        if self.event_tx.as_ref().is_none_or(|tx| tx.is_closed()) {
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

        // Fast path: no pending buffer and channel has immediate capacity -> zero buffering latency!
        if self.pending_delta.is_none() {
            let permit = self
                .event_tx
                .as_ref()
                .and_then(|tx| tx.clone().try_reserve_owned().ok());
            if let Some(permit) = permit {
                let env = self.wrap(
                    PendingDelta {
                        turn,
                        content_index,
                        kind,
                        buffer: delta,
                    }
                    .into_event(),
                );
                self.notify_observers(&env, budget).await;
                permit.send(env);
                return;
            }
        }

        // Coalescing path: channel is full -> append losslessly into pending buffer.
        let hit_cap = match self.pending_delta.as_mut() {
            Some(pending) => {
                pending.buffer.push_str(&delta);
                pending.buffer.len() >= MAX_COALESCED_DELTA_BYTES
            }
            None => {
                let len = delta.len();
                self.pending_delta = Some(PendingDelta {
                    turn,
                    content_index,
                    kind,
                    buffer: delta,
                });
                len >= MAX_COALESCED_DELTA_BYTES
            }
        };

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

    async fn notify_observers(&self, env: &AgentEventEnvelope, budget: &BudgetGuard) {
        let Some(ctx) = self.ctx.as_ref() else {
            return;
        };
        if self.observers.is_empty() || budget.is_aborted() {
            return;
        }
        let is_model_event = matches!(env.event, AgentEvent::ModelEvent { .. });
        let fut = async {
            for obs in &self.observers {
                if is_model_event && !obs.wants_model_events() {
                    continue;
                }
                obs.on_event(ctx, env).await;
            }
        };
        tokio::select! {
            biased;
            _ = budget.cancelled() => {}
            _ = budget.wait_wall_deadline() => {}
            _ = fut => {}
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

fn extract_hot_delta(event: &AgentEvent) -> Option<(u32, usize, DeltaKind, String)> {
    match event {
        AgentEvent::ModelEvent {
            turn,
            event:
                AssistantMessageEvent::TextDelta {
                    content_index,
                    delta,
                },
        } => Some((*turn, *content_index, DeltaKind::Text, delta.clone())),
        AgentEvent::ModelEvent {
            turn,
            event:
                AssistantMessageEvent::ThinkingDelta {
                    content_index,
                    delta,
                },
        } => Some((*turn, *content_index, DeltaKind::Thinking, delta.clone())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Clock;
    use cordis::core::CancelToken;
    use cordis_agent_ir::{RunStatus, StopReason, TurnBudget, Usage};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct SeqClock(AtomicU64);
    impl Clock for SeqClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(1, Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn event_sink_coalesces_hot_deltas_losslessly_with_monotonic_seq() {
        let (tx, mut rx) = mpsc::channel(2);
        let (term_ev_tx, term_ev_rx) = oneshot::channel();
        let (term_res_tx, term_res_rx) = oneshot::channel();
        let budget = BudgetGuard::new(TurnBudget::default(), CancelToken::new(), None);
        let mut sink = EventSink::new(
            "sess-1".to_string(),
            "run-1".to_string(),
            Arc::new(SeqClock(AtomicU64::new(100))),
            tx,
            term_ev_tx,
            term_res_tx,
        );

        // Fill the 2-slot mpsc with RunStarted + TurnStarted.
        sink.emit(
            AgentEvent::RunStarted {
                session_id: "sess-1".to_string(),
                run_id: "run-1".to_string(),
            },
            &budget,
        )
        .await;
        sink.emit(AgentEvent::TurnStarted { turn: 1 }, &budget)
            .await;

        // Channel is now completely full (cap=2); emitting 50 TextDeltas MUST NOT block and
        // MUST coalesce losslessly into ONE envelope!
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

        // Drain the first 2 slots so flushing on terminal/reliable succeeds cleanly.
        let e1 = rx.recv().await.unwrap();
        let e2 = rx.recv().await.unwrap();
        assert_eq!((e1.v, e1.seq), (1, 1));
        assert_eq!((e2.v, e2.seq), (1, 2));

        let result = RunResult {
            session_id: "sess-1".to_string(),
            run_id: "run-1".to_string(),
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
        };
        sink.finish(result, |r| AgentEvent::RunCompleted { result: r })
            .await;

        let e3 = rx.recv().await.unwrap();
        assert!(rx.recv().await.is_none());
        let term = term_ev_rx.await.unwrap();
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
}
