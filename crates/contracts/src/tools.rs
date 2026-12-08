use corin::core::StreamSink;
use corin::{CallContext, ErrorPayload};
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec};

#[corin::service(name = "tools", version = 1, envelope = "object", stream_window = 32)]
pub trait ToolsContract {
    async fn list(&self, ctx: CallContext) -> std::result::Result<Vec<ToolSpec>, ErrorPayload>;

    async fn execute(
        &self,
        ctx: CallContext,
        #[flatten] req: ToolExecutionRequest,
    ) -> std::result::Result<ToolExecutionOutput, ErrorPayload>;

    #[stream]
    async fn execute_stream(
        &self,
        ctx: CallContext,
        #[flatten] req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload>;
}
