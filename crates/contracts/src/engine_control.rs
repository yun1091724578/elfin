use corin::core::TypedStreamSink;
use corin::{CallContext, ErrorPayload};
use elfin_ir::{goal::*, CancelOutcome, SessionAppendResponse};

#[corin::service(
    name = "engine_control",
    version = 1,
    envelope = "object",
    native = true,
    stream_window = 64
)]
pub trait EngineControl {
    async fn check_history(
        &self,
        ctx: CallContext,
        #[flatten] req: ControlledRead,
    ) -> std::result::Result<HistoryCheck, ErrorPayload>;
    async fn cancel_attempt(
        &self,
        ctx: CallContext,
        #[flatten] req: Owner,
    ) -> std::result::Result<CancelOutcome, ErrorPayload>;
    async fn confirm_effect(
        &self,
        ctx: CallContext,
        #[flatten] req: ConfirmEffect,
    ) -> std::result::Result<SessionAppendResponse, ErrorPayload>;
    /// Refusals and terminal evidence are part of the controlled wire protocol.
    #[stream(item = ControlledEvent)]
    async fn run_stream(
        &self,
        ctx: CallContext,
        #[flatten] req: ControlledRun,
        sink: TypedStreamSink<ControlledEvent>,
    ) -> std::result::Result<(), ErrorPayload>;
}
