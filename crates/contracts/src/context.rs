use corin::{CallContext, ErrorPayload};
use elfin_ir::{
    ContextEstimateRequest, ContextEstimateResponse, ContextOverflowRequest,
    ContextOverflowResponse, ContextPrepareRequest, ContextPrepareResponse,
};

#[corin::service(name = "context", version = 1, envelope = "object")]
pub trait ContextContract {
    async fn prepare(
        &self,
        ctx: CallContext,
        #[flatten] req: ContextPrepareRequest,
    ) -> std::result::Result<ContextPrepareResponse, ErrorPayload>;

    async fn on_overflow(
        &self,
        ctx: CallContext,
        #[flatten] req: ContextOverflowRequest,
    ) -> std::result::Result<ContextOverflowResponse, ErrorPayload>;

    /// Explicit compaction (e.g. user `/compact`): forces checkpoint compaction and preserves
    /// the resulting checkpoint without degrading into destructive ephemeral `OverflowShrink`.
    async fn compact(
        &self,
        ctx: CallContext,
        #[flatten] req: ContextPrepareRequest,
    ) -> std::result::Result<ContextOverflowResponse, ErrorPayload>;

    async fn estimate(
        &self,
        ctx: CallContext,
        #[flatten] req: ContextEstimateRequest,
    ) -> std::result::Result<ContextEstimateResponse, ErrorPayload>;
}
