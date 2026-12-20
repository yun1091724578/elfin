//! Cancel-safe `EngineEventStream` handle and Corin `StreamSink` contract bridge
//! (drop cancellation, panic/abort fail-closed settlement, and missing-terminal fallback).

use crate::error::{EngineError, EngineErrorExt, EngineResult};
use crate::event::TerminalEventBundle;
use crate::session::Clock;
use corin::core::{CancelToken, ErrorPayload, ManagedStreamSink, PushOutcome, StreamSink};
use elfin_ir::{
    AgentEvent, AgentEventEnvelope, RunResult, RunStatus, Usage, AGENT_EVENT_SCHEMA_VERSION,
};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Cancel-safe streaming handle for an active `engine@1::run`.
///
/// Guarantees (matching `elfin-provider`'s `AssistantMessageEventStream`):
/// - Dropping an unfinished [`EngineEventStream`] immediately fires `run_cancel`, letting the
///   scoped loop task abort in-flight work, persist transactional history (`<turn_aborted>`),
///   and release the session lock cleanly.
/// - Non-terminal events travel on a bounded `mpsc` channel, while the unique terminal
///   [`AgentEvent`] and [`RunResult`] travel on dedicated non-blocking `oneshot` channels so
///   `App::close()`, `cancel()`, and slow consumers NEVER deadlock and NEVER lose the terminal
///   settlement event.
/// - [`EngineEventStream::result`] is idempotent and cancel-safe across `tokio::select!`.
pub struct EngineEventStream {
    events: mpsc::Receiver<AgentEventEnvelope>,
    terminal_event_rx: Option<oneshot::Receiver<TerminalEventBundle>>,
    deferred_terminal: Option<AgentEventEnvelope>,
    terminal_result_rx: Option<oneshot::Receiver<RunResult>>,
    final_result: Option<RunResult>,
    run_cancel: CancelToken,
    finished: bool,
}

impl EngineEventStream {
    pub(crate) fn new(
        events: mpsc::Receiver<AgentEventEnvelope>,
        terminal_event_rx: oneshot::Receiver<TerminalEventBundle>,
        terminal_result_rx: oneshot::Receiver<RunResult>,
        run_cancel: CancelToken,
    ) -> Self {
        Self {
            events,
            terminal_event_rx: Some(terminal_event_rx),
            deferred_terminal: None,
            terminal_result_rx: Some(terminal_result_rx),
            final_result: None,
            run_cancel,
            finished: false,
        }
    }

    /// Receive the next [`AgentEventEnvelope`], draining buffered non-terminal events (plus any
    /// lossless overflow coalesced delta) before delivering the single terminal `Run*` envelope.
    /// Cancel-safe across `tokio::select!`.
    pub async fn next(&mut self) -> Option<AgentEventEnvelope> {
        if let Some(ev) = self.events.recv().await {
            return Some(ev);
        }
        if let Some(term) = self.deferred_terminal.take() {
            self.finished = true;
            return Some(term);
        }
        if let Some(rx) = self.terminal_event_rx.as_mut() {
            let bundle = rx.await.ok();
            self.terminal_event_rx = None;
            if let Some(bundle) = bundle {
                if let Some(delta) = bundle.flushed_delta {
                    self.deferred_terminal = Some(bundle.terminal);
                    return Some(delta);
                }
                self.finished = true;
                return Some(bundle.terminal);
            }
        }
        self.finished = true;
        None
    }

    /// Drain remaining events and resolve to the final [`RunResult`]. Idempotent and
    /// cancel-safe across `tokio::select!`.
    pub async fn result(&mut self) -> EngineResult<RunResult> {
        if let Some(cached) = &self.final_result {
            return Ok(cached.clone());
        }
        while self.next().await.is_some() {}
        self.finished = true;
        let res = if let Some(rx) = self.terminal_result_rx.as_mut() {
            let out = rx.await.map_err(|_| {
                EngineError::protocol("engine run stream closed without a terminal result")
            });
            self.terminal_result_rx = None;
            out?
        } else {
            return Err(EngineError::protocol("engine run result already consumed"));
        };
        self.final_result = Some(res.clone());
        Ok(res)
    }

    /// Explicitly cancel this active run.
    pub fn cancel(&self) {
        self.run_cancel.cancel();
    }
}

impl Drop for EngineEventStream {
    fn drop(&mut self) {
        if !self.finished {
            self.run_cancel.cancel();
        }
    }
}

pub(crate) fn engine_producer(sink: StreamSink) -> ManagedStreamSink {
    sink.into_managed(
        EngineError::cancelled("engine run stream task aborted").to_abi_error_payload(),
    )
    .with_panic_payload(
        ErrorPayload::new("engine run stream producer panicked")
            .with_code("host_panic")
            .with_category("internal")
            .with_certainty("unknown")
            .with_retry("never"),
    )
}

pub(crate) async fn drive_engine_contract_stream(
    mut stream: EngineEventStream,
    sink: ManagedStreamSink,
    fallback_session_id: String,
    fallback_client_run_id: Option<String>,
    fallback_parent_run_id: Option<String>,
    clock: Arc<dyn Clock>,
) {
    let mut saw_terminal = false;
    while let Some(event) = stream.next().await {
        saw_terminal |= event.is_terminal();
        let value = match serde_json::to_value(&event) {
            Ok(value) => value,
            Err(err) => {
                let payload =
                    EngineError::protocol(format!("failed to serialize agent event: {err}"))
                        .to_abi_error_payload();
                sink.fail_after_drain_payload(payload);
                return;
            }
        };
        if sink.send(value).await != PushOutcome::Sent {
            return;
        }
    }
    if !saw_terminal {
        let err = EngineError::protocol("engine run stream ended without a terminal event");
        let payload = err.to_abi_error_payload();
        let fallback = AgentEventEnvelope {
            v: AGENT_EVENT_SCHEMA_VERSION,
            seq: 1,
            ts_ms: clock.now_ms(),
            session_id: fallback_session_id.clone(),
            run_id: String::new(),
            event: AgentEvent::RunFailed {
                error: err.clone(),
                partial: None,
                result: RunResult {
                    session_id: fallback_session_id,
                    run_id: String::new(),
                    client_run_id: fallback_client_run_id,
                    parent_run_id: fallback_parent_run_id,
                    status: RunStatus::Failed,
                    stop_reason: None,
                    budget_reason: None,
                    error: Some(err),
                    final_message: None,
                    turns: 0,
                    tool_calls: 0,
                    usage: Usage::default(),
                    unconsumed_steers: Vec::new(),
                    event_seq_start: 1,
                    event_seq_end: 1,
                },
            },
        };
        let value = match serde_json::to_value(&fallback) {
            Ok(value) => value,
            Err(err) => {
                let ser_payload = EngineError::protocol(format!(
                    "failed to serialize terminal fallback event: {err}"
                ))
                .to_abi_error_payload();
                sink.fail_after_drain_payload(ser_payload);
                return;
            }
        };
        sink.fail_with_trailing_payload(value, payload);
        return;
    }
    sink.close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SystemClock;

    #[tokio::test]
    async fn engine_stream_missing_terminal_delivers_fallback_then_structured_protocol_error() {
        let (ev_tx, ev_rx) = mpsc::channel(4);
        let (term_tx, term_rx) = oneshot::channel();
        let (res_tx, res_rx) = oneshot::channel();
        drop(ev_tx);
        drop(term_tx);
        drop(res_tx);

        let inner = EngineEventStream::new(ev_rx, term_rx, res_rx, CancelToken::new());
        let (sink, mut outbound) = StreamSink::new(1);
        assert_eq!(sink.push(serde_json::json!("accepted")), PushOutcome::Sent);
        let sink = engine_producer(sink);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            drive_engine_contract_stream(
                inner,
                sink,
                "s-proto".to_string(),
                None,
                None,
                Arc::new(SystemClock),
            ),
        )
        .await
        .expect("terminal fallback cannot wait for another credit");

        assert_eq!(
            outbound.next().await.unwrap(),
            Some(serde_json::json!("accepted"))
        );
        let fallback_val = outbound
            .next()
            .await
            .unwrap()
            .expect("fallback RunFailed event must drain before transport failure");
        let env: AgentEventEnvelope = serde_json::from_value(fallback_val).unwrap();
        assert!(matches!(env.event, AgentEvent::RunFailed { .. }));

        let terminal_err = outbound
            .next()
            .await
            .expect_err("missing terminal must settle transport with structured Err");
        let payload = terminal_err
            .downcast_ref::<ErrorPayload>()
            .expect("transport failure must retain ErrorPayload");
        assert_eq!(payload.code, "engine.protocol");
        assert_eq!(payload.category, "protocol");
    }

    #[tokio::test]
    async fn engine_stream_aborted_producer_settles_sink_with_structured_error() {
        let (_ev_tx, ev_rx) = mpsc::channel(4);
        let (_term_tx, term_rx) = oneshot::channel();
        let (_res_tx, res_rx) = oneshot::channel();
        let inner = EngineEventStream::new(ev_rx, term_rx, res_rx, CancelToken::new());
        let (sink, mut outbound) = StreamSink::new(2);
        let sink = engine_producer(sink);
        let handle = tokio::spawn(async move {
            drive_engine_contract_stream(
                inner,
                sink,
                "s-abort".to_string(),
                None,
                None,
                Arc::new(SystemClock),
            )
            .await;
        });
        tokio::task::yield_now().await;
        handle.abort();
        let _ = handle.await;

        let err = outbound
            .next()
            .await
            .expect_err("aborted stream producer must not produce silent clean EOF");
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("aborted stream failure must carry ErrorPayload");
        assert_eq!(payload.code, "engine.cancelled");
        assert_eq!(payload.category, "cancel");
    }

    #[tokio::test]
    async fn engine_stream_dropped_before_first_poll_still_settles_with_cancelled() {
        let (_ev_tx, ev_rx) = mpsc::channel(4);
        let (_term_tx, term_rx) = oneshot::channel();
        let (_res_tx, res_rx) = oneshot::channel();
        let inner = EngineEventStream::new(ev_rx, term_rx, res_rx, CancelToken::new());
        let (sink, mut outbound) = StreamSink::new(2);
        let sink = engine_producer(sink);
        let unpolled = drive_engine_contract_stream(
            inner,
            sink,
            "s-unpolled".to_string(),
            None,
            None,
            Arc::new(SystemClock),
        );
        // Drop without ever polling `unpolled`.
        drop(unpolled);

        let err = outbound
            .next()
            .await
            .expect_err("unpolled driver drop must settle sink with engine.cancelled");
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("unpolled drop failure must carry ErrorPayload");
        assert_eq!(payload.code, "engine.cancelled");
        assert_eq!(payload.category, "cancel");
    }

    #[tokio::test]
    async fn engine_stream_pre_cancelled_biased_select_before_first_poll_settles_with_cancelled() {
        let (_ev_tx, ev_rx) = mpsc::channel(4);
        let (_term_tx, term_rx) = oneshot::channel();
        let (_res_tx, res_rx) = oneshot::channel();
        let inner = EngineEventStream::new(ev_rx, term_rx, res_rx, CancelToken::new());
        let (sink, mut outbound) = StreamSink::new(2);
        let scoped_cancel = CancelToken::new();
        scoped_cancel.cancel();

        // Mirror `EngineContractImpl::run_stream`: the producer is constructed synchronously BEFORE
        // the `async move` future is created, and `scoped_cancel` is already ready on poll #1.
        let sink = engine_producer(sink);
        let task = async move {
            let driver = drive_engine_contract_stream(
                inner,
                sink,
                "s-pre-cancel-select".to_string(),
                None,
                None,
                Arc::new(SystemClock),
            );
            tokio::select! {
                biased;
                _ = scoped_cancel.cancelled() => {}
                () = driver => {}
            }
        };
        task.await;

        let err = outbound
            .next()
            .await
            .expect_err("biased select winning before driver poll #1 must still settle cancelled");
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("failure must carry ErrorPayload");
        assert_eq!(payload.code, "engine.cancelled");
        assert_eq!(payload.category, "cancel");
    }
}
