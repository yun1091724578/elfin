use corin::core::StreamSink;
use corin::{CallContext, ErrorPayload};
use elfin_ir::{AssistantMessage, ProviderCallRequest, WireModelSummary};

#[corin::service(
    name = "provider",
    version = 1,
    envelope = "object",
    stream_window = 64
)]
pub trait ProviderContract {
    async fn list_models(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<Vec<WireModelSummary>, ErrorPayload>;

    async fn complete(
        &self,
        ctx: CallContext,
        #[flatten] req: ProviderCallRequest,
    ) -> std::result::Result<AssistantMessage, ErrorPayload>;

    #[stream]
    async fn stream(
        &self,
        ctx: CallContext,
        #[flatten] req: ProviderCallRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload>;
}
