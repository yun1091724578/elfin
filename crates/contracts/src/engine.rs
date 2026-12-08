use cordis::core::StreamSink;
use cordis::{CallContext, ErrorPayload};
use elfin_ir::{
    CancelOutcome, CancelRequest, RunRequest, RunResult, SessionDeleteRequest,
    SessionDeleteResponse, SessionForkRequest, SessionForkResponse, SessionListResponse,
    SessionRequest, SessionResetResponse, SessionSnapshot, SteerOutcome, SteerRequest,
};

#[cordis::service(name = "engine", version = 1, envelope = "object", stream_window = 64)]
pub trait EngineContract {
    async fn run(
        &self,
        ctx: CallContext,
        #[flatten] req: RunRequest,
    ) -> std::result::Result<RunResult, ErrorPayload>;

    async fn steer(
        &self,
        ctx: CallContext,
        #[flatten] req: SteerRequest,
    ) -> std::result::Result<SteerOutcome, ErrorPayload>;

    async fn cancel(
        &self,
        ctx: CallContext,
        #[flatten] req: CancelRequest,
    ) -> std::result::Result<CancelOutcome, ErrorPayload>;

    async fn get_session(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionRequest,
    ) -> std::result::Result<SessionSnapshot, ErrorPayload>;

    async fn reset_session(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionRequest,
    ) -> std::result::Result<SessionResetResponse, ErrorPayload>;

    async fn list_sessions(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SessionListResponse, ErrorPayload>;

    async fn delete_session(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionDeleteRequest,
    ) -> std::result::Result<SessionDeleteResponse, ErrorPayload>;

    async fn fork_session(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionForkRequest,
    ) -> std::result::Result<SessionForkResponse, ErrorPayload>;

    async fn compact_session(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionRequest,
    ) -> std::result::Result<String, ErrorPayload>;

    #[stream]
    async fn run_stream(
        &self,
        ctx: CallContext,
        #[flatten] req: RunRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload>;
}
