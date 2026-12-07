//! Shared `"tools@1"` Cordis `ToolsContract` error envelope & streaming helpers.
//!
//! Centralizes structured ADR 0004 `ErrorPayload` construction and streaming frame helpers
//! used across [`crate::service::ToolsService`], [`crate::composite::CompositeToolsService`],
//! [`crate::mcp::McpToolsService`], and [`crate::remote::RemoteToolsService`].

use cordis::core::{ErrorPayload, StreamSink};
use elfin_ir::{ToolExecutionOutput, ToolStreamFrame};

pub(crate) const TOOLS_STREAM_WINDOW: usize = 32;

pub(crate) fn protocol_payload(
    msg: impl Into<String>,
    certainty: &str,
    retry: &str,
) -> ErrorPayload {
    ErrorPayload::new(msg.into())
        .with_code("tools.protocol")
        .with_category("protocol")
        .with_certainty(certainty)
        .with_retry(retry)
}

pub(crate) fn cancel_payload(msg: impl Into<String>, certainty: &str) -> ErrorPayload {
    ErrorPayload::new(msg.into())
        .with_code("host_cancel")
        .with_category("cancel")
        .with_certainty(certainty)
        .with_retry("unknown")
}

pub(crate) fn cordis_error_to_payload(err: &(dyn std::error::Error + 'static)) -> ErrorPayload {
    let payload = cordis::core::to_error_payload(err);
    if !payload.code.is_empty() && payload.code != "unknown" {
        return payload;
    }
    protocol_payload(err.to_string(), "unknown", "unknown")
}

pub(crate) async fn send_final_stream_frame(
    sink: &StreamSink,
    output: ToolExecutionOutput,
    certainty: &str,
    retry: &str,
) -> std::result::Result<(), Box<ErrorPayload>> {
    let frame = serde_json::to_value(ToolStreamFrame::Final { output }).map_err(|e| {
        Box::new(protocol_payload(
            format!("failed to serialize tools@1::execute_stream frame: {e}"),
            certainty,
            retry,
        ))
    })?;
    let _ = sink.send(frame).await;
    sink.close();
    Ok(())
}
