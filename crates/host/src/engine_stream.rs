//! Shared `engine@1` stream consumption for CLI rendering and SWE evaluation.
use corin::core::{Error, ErrorPayload, TypedAsyncStream};
use elfin_contracts::wire_decode_error;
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
    stream: &mut TypedAsyncStream<AgentEventEnvelope>,
    on_terminal: impl FnOnce(),
) -> Result<AgentEventEnvelope, EngineStreamFailure> {
    let envelope = stream
        .next()
        .await
        .map_err(|err| match wire_decode_error(&err) {
            Some(message) => protocol(format!("failed to decode engine agent event: {message}")),
            None => err,
        })?
        .ok_or_else(|| protocol("engine run stream closed without a terminal result"))?;
    if let Some(result) = envelope.terminal_result() {
        on_terminal();
        // The engine closes immediately after delivery; never wait indefinitely
        // for a broken producer, even when the run itself had no wall deadline.
        let error = match tokio::time::timeout(Duration::from_secs(1), stream.next()).await {
            Ok(Ok(None)) => return Ok(envelope),
            Ok(Err(error)) if wire_decode_error(&error).is_none() => error,
            Ok(Ok(Some(_)) | Err(_)) => {
                protocol("engine run stream emitted an event after its terminal result")
            }
            Err(_) => protocol("engine run stream did not close after its terminal result"),
        };
        return Err(EngineStreamFailure {
            error,
            unconsumed_steers: result.unconsumed_steers.clone(),
        });
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::{to_error_payload, StreamSink, TypedStreamSink};

    #[tokio::test]
    async fn malformed_wire_frame_keeps_the_engine_protocol_error() {
        let (input, wire) = StreamSink::new(1);
        input.close_with(serde_json::json!({"not_an_event": true}));
        let (sink, mut stream) = TypedStreamSink::new(1);
        sink.bridge_from(
            input,
            wire,
            async { Ok(()) },
            serde_json::from_value,
            "host.stream_deserialization_failed",
        )
        .await
        .unwrap();
        let failure = next_engine_event(&mut stream, || panic!("malformed terminal"))
            .await
            .unwrap_err();
        let payload = to_error_payload(failure.error.as_ref());
        assert_eq!(payload.code, "engine.protocol");
        assert!(payload
            .error
            .starts_with("failed to decode engine agent event:"));
    }
}
