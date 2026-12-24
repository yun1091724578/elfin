//! Shared `engine@1` stream consumption for CLI rendering and SWE evaluation.
use corin::core::{AsyncStream, Error, ErrorPayload};
use elfin_ir::{AgentEventEnvelope, UserContent};
use std::time::Duration;

#[derive(Debug)]
pub struct EngineStreamFailure {
    pub error: Error,
    pub unconsumed_steers: Vec<Vec<UserContent>>,
}

impl From<Error> for EngineStreamFailure {
    fn from(error: Error) -> Self {
        Self {
            error,
            unconsumed_steers: Vec::new(),
        }
    }
}

fn protocol(message: impl Into<String>) -> Error {
    Box::new(
        ErrorPayload::new(message.into())
            .with_code("engine.protocol")
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("unknown"),
    )
}

/// Read until the first terminal envelope, inclusive. Callers stop iterating on
/// that envelope: it is only returned after a clean transport close.
pub async fn next_engine_event(
    stream: &mut AsyncStream,
    on_terminal: impl FnOnce(),
) -> Result<AgentEventEnvelope, EngineStreamFailure> {
    let value = stream
        .next()
        .await?
        .ok_or_else(|| protocol("engine run stream closed without a terminal result"))?;
    let envelope: AgentEventEnvelope = serde_json::from_value(value)
        .map_err(|err| protocol(format!("failed to decode engine agent event: {err}")))?;
    if let Some(result) = envelope.terminal_result() {
        on_terminal();
        // The engine closes immediately after delivery; never wait indefinitely
        // for a broken producer, even when the run itself had no wall deadline.
        let error = match tokio::time::timeout(Duration::from_secs(1), stream.next()).await {
            Ok(Ok(None)) => return Ok(envelope),
            Ok(Ok(Some(_))) => {
                protocol("engine run stream emitted an event after its terminal result")
            }
            Ok(Err(error)) => error,
            Err(_) => protocol("engine run stream did not close after its terminal result"),
        };
        return Err(EngineStreamFailure {
            error,
            unconsumed_steers: result.unconsumed_steers.clone(),
        });
    }
    Ok(envelope)
}
