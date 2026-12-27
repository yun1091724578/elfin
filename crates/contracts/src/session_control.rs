use corin::{CallContext, ErrorPayload};
use elfin_ir::{goal::*, SessionAppendResponse, SessionLoadRequest};

#[corin::service(
    name = "session_control",
    version = 1,
    envelope = "object",
    native = true
)]
pub trait SessionControl {
    async fn goal_load(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionLoadRequest,
    ) -> std::result::Result<GoalView, ErrorPayload>;
    async fn goal_cas(
        &self,
        ctx: CallContext,
        #[flatten] req: GoalCas,
    ) -> std::result::Result<GoalRecord, ErrorPayload>;
    async fn ordinary(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionLoadRequest,
    ) -> std::result::Result<bool, ErrorPayload>;
    async fn controlled_read(
        &self,
        ctx: CallContext,
        #[flatten] req: ControlledRead,
    ) -> std::result::Result<Admission, ErrorPayload>;
    async fn controlled_append(
        &self,
        ctx: CallContext,
        #[flatten] req: ControlledAppend,
    ) -> std::result::Result<SessionAppendResponse, ErrorPayload>;
    async fn confirm_effect(
        &self,
        ctx: CallContext,
        #[flatten] req: ConfirmEffect,
    ) -> std::result::Result<SessionAppendResponse, ErrorPayload>;
    async fn diagnose_tail(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionLoadRequest,
    ) -> std::result::Result<TailProof, ErrorPayload>;
    async fn repair_tail(
        &self,
        ctx: CallContext,
        #[flatten] req: TailProof,
    ) -> std::result::Result<SessionAppendResponse, ErrorPayload>;
}
