use corin::core::TypedStreamSink;
use corin::{CallContext, ErrorPayload};
use elfin_ir::{AssistantMessage, AssistantMessageEvent, ProviderCallRequest, WireModelSummary};

#[corin::service(
    name = "provider",
    version = 1,
    envelope = "object",
    native = true,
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

    #[stream(item = AssistantMessageEvent)]
    async fn stream(
        &self,
        ctx: CallContext,
        #[flatten] req: ProviderCallRequest,
        sink: TypedStreamSink<AssistantMessageEvent>,
    ) -> std::result::Result<(), ErrorPayload>;
}
