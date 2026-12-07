//! Shared `"tools@1"` Cordis `ExternService` wire-dispatch primitives.
//!
//! Centralizes method metadata, error envelope construction, request decoding,
//! and streaming frame helpers used across [`crate::service::ToolsService`],
//! [`crate::composite::CompositeToolsService`], [`crate::mcp::McpToolsService`],
//! and [`crate::remote::RemoteToolsService`].

use cordis::core::{BoxFuture, Config, ErrorPayload, PushOutcome, StreamSink};
use elfin_ir::{unwrap_wire_args, ToolExecutionOutput, ToolExecutionRequest, ToolStreamFrame};

pub(crate) const TOOLS_SERVICE_NAME: &str = "tools";
pub(crate) const TOOLS_SERVICE_VERSION: u32 = 1;
pub(crate) const TOOLS_STREAM_WINDOW: usize = 32;

pub(crate) fn tools_methods() -> Vec<String> {
    vec!["list".to_string(), "execute".to_string()]
}

pub(crate) fn tools_has_method(method: &str) -> bool {
    matches!(method, "list" | "execute")
}

pub(crate) fn bad_request_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.bad_request")
            .with_category("business")
            .with_certainty("reported")
            .with_retry("never"),
    )
}

pub(crate) fn unknown_method_err(method: &str) -> cordis::core::Error {
    bad_request_err(format!("tools@1 has no method `{method}`"))
}

pub(crate) fn protocol_err(
    msg: impl Into<String>,
    certainty: &str,
    retry: &str,
) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.protocol")
            .with_category("protocol")
            .with_certainty(certainty)
            .with_retry(retry),
    )
}

pub(crate) fn cancel_err(msg: impl Into<String>, certainty: &str) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("host_cancel")
            .with_category("cancel")
            .with_certainty(certainty)
            .with_retry("unknown"),
    )
}

pub(crate) fn err_future<T: Send + 'static>(
    err: cordis::core::Error,
) -> BoxFuture<cordis::core::Result<T>> {
    Box::pin(async move { Err(err) })
}

pub(crate) fn decode_execute_request(
    args: Config,
) -> std::result::Result<ToolExecutionRequest, cordis::core::Error> {
    serde_json::from_value(unwrap_wire_args(args))
        .map_err(|e| bad_request_err(format!("invalid tools@1::execute request: {e}")))
}

pub(crate) fn stream_unary_call(
    fut: BoxFuture<cordis::core::Result<Config>>,
    sink: StreamSink,
) -> BoxFuture<cordis::core::Result<()>> {
    Box::pin(async move {
        let val = fut.await?;
        match sink.send(val).await {
            PushOutcome::Sent => {
                sink.close();
                Ok(())
            }
            _ => Ok(()),
        }
    })
}

pub(crate) async fn send_final_stream_frame(
    sink: &StreamSink,
    output: ToolExecutionOutput,
    certainty: &str,
    retry: &str,
) -> cordis::core::Result<()> {
    let frame = serde_json::to_value(ToolStreamFrame::Final { output }).map_err(|e| {
        protocol_err(
            format!("failed to serialize tools@1::execute frame: {e}"),
            certainty,
            retry,
        )
    })?;
    let _ = sink.send(frame).await;
    sink.close();
    Ok(())
}
