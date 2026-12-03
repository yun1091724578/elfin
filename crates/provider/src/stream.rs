use crate::error::{ProviderError, ProviderErrorKind, Result, TimeoutPhase};
use crate::types::{AssistantMessage, AssistantMessageEvent, StopReason};
use cordis::core::CancelToken;
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};

/// Combines caller cancellation, stream-drop cancellation, batch cancellation, and Cordis
/// fiber lifecycle cancellation into a single linked [`CancelToken`] with zero per-await
/// allocations.
#[derive(Clone)]
pub struct CancelGroup {
    token: CancelToken,
}

impl Default for CancelGroup {
    fn default() -> Self {
        Self {
            token: CancelToken::new(),
        }
    }
}

impl CancelGroup {
    pub fn new(tokens: impl IntoIterator<Item = CancelToken>) -> Self {
        let collected: Vec<CancelToken> = tokens.into_iter().collect();
        Self {
            token: CancelToken::link_all(collected.iter()),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }

    /// Access the unified underlying [`CancelToken`].
    pub fn token(&self) -> &CancelToken {
        &self.token
    }
}

/// Unified async event stream returned by `ProviderService::stream`.
///
/// Consumers can either iterate events via `next().await` and then await `result().await`,
/// or skip directly to `result().await` (which drains remaining events and returns the
/// finalized `AssistantMessage`).
///
/// Guarantees:
/// - Dropping the stream immediately cancels the underlying in-flight request.
/// - Terminal events (`Done` / `Error`) travel on a dedicated non-blocking oneshot channel,
///   so releasing the upstream HTTP connection on cancel/timeout NEVER drops the terminal
///   error event even when the main event queue is full under backpressure.
pub struct AssistantMessageEventStream {
    events: mpsc::Receiver<AssistantMessageEvent>,
    terminal_rx: Option<oneshot::Receiver<AssistantMessageEvent>>,
    result_rx: Option<oneshot::Receiver<Result<AssistantMessage>>>,
    final_result: Option<Result<AssistantMessage>>,
    drop_cancel: CancelToken,
}

impl Drop for AssistantMessageEventStream {
    fn drop(&mut self) {
        self.drop_cancel.cancel();
    }
}

impl AssistantMessageEventStream {
    pub fn channel(buffer: usize) -> (EventStreamProducer, Self, CancelToken) {
        let (ev_tx, ev_rx) = mpsc::channel(buffer.max(8));
        let (term_tx, term_rx) = oneshot::channel();
        let (res_tx, res_rx) = oneshot::channel();
        let drop_cancel = CancelToken::new();
        (
            EventStreamProducer {
                events: Some(ev_tx),
                terminal_tx: Some(term_tx),
                result_tx: Some(res_tx),
                emitted_content: false,
            },
            Self {
                events: ev_rx,
                terminal_rx: Some(term_rx),
                result_rx: Some(res_rx),
                final_result: None,
                drop_cancel: drop_cancel.clone(),
            },
            drop_cancel,
        )
    }

    /// Receive the next streaming event, or `None` when the stream has terminated.
    /// Cancel-safe: keeps `terminal_rx` inside `self` across `.await` so dropping a
    /// pending `next()` future in `tokio::select!` never loses the terminal event.
    pub async fn next(&mut self) -> Option<AssistantMessageEvent> {
        if let Some(ev) = self.events.recv().await {
            return Some(ev);
        }
        if let Some(rx) = self.terminal_rx.as_mut() {
            let res = rx.await.ok();
            self.terminal_rx = None;
            return res;
        }
        None
    }

    /// Wait for the stream to finish and return the finalized `AssistantMessage` (or error).
    /// Cancel-safe: keeps `result_rx` inside `self` across `.await` so dropping a pending
    /// `result()` future in `tokio::select!` never loses the final result.
    pub async fn result(&mut self) -> Result<AssistantMessage> {
        if let Some(res) = &self.final_result {
            return res.clone();
        }
        // Drain any unconsumed events so the producer is never blocked on backpressure.
        while self.next().await.is_some() {}
        let res = if let Some(rx) = self.result_rx.as_mut() {
            let out = rx.await.unwrap_or_else(|_| {
                Err(ProviderError::new(
                    ProviderErrorKind::Protocol,
                    "provider stream producer terminated without sending final result",
                ))
            });
            self.result_rx = None;
            out
        } else {
            Err(ProviderError::new(
                ProviderErrorKind::Protocol,
                "stream result already consumed",
            ))
        };
        self.final_result = Some(res.clone());
        res
    }
}

pub struct EventStreamProducer {
    events: Option<mpsc::Sender<AssistantMessageEvent>>,
    terminal_tx: Option<oneshot::Sender<AssistantMessageEvent>>,
    result_tx: Option<oneshot::Sender<Result<AssistantMessage>>>,
    emitted_content: bool,
}

impl EventStreamProducer {
    /// Emit a non-terminal event while respecting cancellation and the total attempt deadline
    /// during backpressure waits.
    ///
    /// Note: Only substantive content delivery (`TextDelta`, `ThinkingDelta`, `ToolCallStart`,
    /// `ToolCallDelta`) sets `emitted_content = true`, so empty block-open frames never block
    /// configured `retry_on_empty_response`.
    pub async fn emit_cancellable(
        &mut self,
        event: AssistantMessageEvent,
        cancel: &CancelGroup,
        total_deadline: Instant,
    ) -> Result<()> {
        if event.is_substantive() {
            self.emitted_content = true;
        }
        let Some(tx) = self.events.as_ref() else {
            return Err(ProviderError::cancelled("stream producer already closed"));
        };
        let now = Instant::now();
        if now >= total_deadline {
            return Err(ProviderError::timeout(
                TimeoutPhase::Total,
                "total stream timeout exceeded during event backpressure",
            ));
        }
        if let Ok(permit) = tx.try_reserve() {
            permit.send(event);
            return Ok(());
        }
        let rem = total_deadline.saturating_duration_since(now);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ProviderError::cancelled("request cancelled during event backpressure")),
            _ = tokio::time::sleep(rem) => Err(ProviderError::timeout(TimeoutPhase::Total, "total stream timeout exceeded during event backpressure")),
            send_res = tx.send(event) => {
                if send_res.is_ok() {
                    Ok(())
                } else {
                    Err(ProviderError::cancelled("stream consumer dropped"))
                }
            }
        }
    }

    pub fn has_emitted_content(&self) -> bool {
        self.emitted_content
    }

    /// Close the delta channel and deliver `Done` via the non-blocking terminal slot.
    /// Sends `result_tx` BEFORE `terminal_tx` and closing `events` so consumers observing
    /// stream completion always find `result_rx` already populated.
    pub async fn finish_ok(mut self, message: AssistantMessage) {
        let reason = message.stop_reason;
        if let Some(tx) = self.result_tx.take() {
            let _ = tx.send(Ok(message.clone()));
        }
        if let Some(tx) = self.terminal_tx.take() {
            let _ = tx.send(AssistantMessageEvent::Done { reason, message });
        }
        self.events.take();
    }

    /// Close the delta channel and deliver `Error` via the non-blocking terminal slot,
    /// guaranteeing delivery once the consumer resumes draining even under full backpressure.
    pub async fn finish_err(mut self, err: ProviderError, mut partial: AssistantMessage) {
        let reason = match err.kind {
            ProviderErrorKind::Cancelled => StopReason::Aborted,
            _ => StopReason::Error,
        };
        partial.stop_reason = reason;
        partial.error_message = Some(err.message.clone());
        if let Some(tx) = self.result_tx.take() {
            let _ = tx.send(Err(err.clone()));
        }
        if let Some(tx) = self.terminal_tx.take() {
            let _ = tx.send(AssistantMessageEvent::Error {
                reason,
                error: err.kind.clone(),
                message: err.message.clone(),
                status: err.status,
                provider_code: err.provider_code.clone(),
                retry_after_ms: err
                    .retry_after
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                partial,
            });
        }
        self.events.take();
    }
}

impl Drop for EventStreamProducer {
    fn drop(&mut self) {
        let msg = "stream producer dropped before completing".to_string();
        if let Some(tx) = self.result_tx.take() {
            let _ = tx.send(Err(ProviderError::new(
                ProviderErrorKind::Protocol,
                msg.clone(),
            )));
        }
        if let Some(tx) = self.terminal_tx.take() {
            let _ = tx.send(AssistantMessageEvent::Error {
                reason: StopReason::Error,
                error: ProviderErrorKind::Protocol,
                message: msg.clone(),
                status: None,
                provider_code: None,
                retry_after_ms: None,
                partial: AssistantMessage {
                    content: Vec::new(),
                    api: crate::types::Api::OpenAiCompletions,
                    provider: String::new(),
                    model: String::new(),
                    usage: Default::default(),
                    stop_reason: StopReason::Error,
                    error_message: Some(msg),
                    response_id: None,
                    timestamp: 0,
                },
            });
        }
        self.events.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Model;
    use std::time::Duration;

    #[tokio::test]
    async fn next_is_cancel_safe_while_awaiting_terminal_rx() {
        let (mut prod, mut stream, _cancel) = AssistantMessageEventStream::channel(4);
        // Close the delta channel immediately so `stream.next()` bypasses `events.recv()`
        // and parks directly on `self.terminal_rx`.
        prod.events.take();

        let tx = prod.terminal_tx.take().expect("terminal_tx present");
        let _rtx = prod.result_tx.take();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let msg = AssistantMessage::empty_for(&Model::openai_completions(
                "gpt-4o",
                "http://mock.local/v1",
            ));
            let _ = tx.send(AssistantMessageEvent::Done {
                reason: StopReason::Stop,
                message: msg,
            });
        });

        // Cancel `stream.next()` while it is actively polling `self.terminal_rx`.
        tokio::select! {
            _ = stream.next() => panic!("terminal_rx should not be ready at 10ms"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }

        // Subsequent `next()` must still receive the `Done` terminal event (old `.take()` dropped it).
        let ev = stream.next().await;
        assert!(matches!(ev, Some(AssistantMessageEvent::Done { .. })));
    }

    #[tokio::test]
    async fn r4_p1_stream_result_is_cancel_safe_across_select() {
        let (mut prod, mut stream, _cancel) = AssistantMessageEventStream::channel(4);
        prod.events.take();
        let msg = AssistantMessage::empty_for(&Model::openai_completions(
            "gpt-4o",
            "http://mock.local/v1",
        ));
        let term_tx = prod.terminal_tx.take().expect("terminal_tx present");
        let _ = term_tx.send(AssistantMessageEvent::Done {
            reason: StopReason::Stop,
            message: msg.clone(),
        });
        let res_tx = prod.result_tx.take().expect("result_tx present");
        let msg_send = msg.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = res_tx.send(Ok(msg_send));
        });

        // Cancel `stream.result()` while it is parked on `self.result_rx`.
        tokio::select! {
            _ = stream.result() => panic!("result_rx should not be ready at 10ms"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }

        // Subsequent `result()` must STILL succeed with the finalized message!
        let final_msg = stream
            .result()
            .await
            .expect("cancelled stream.result() must preserve result_rx across select!");
        assert_eq!(final_msg.model, msg.model);
    }
}
