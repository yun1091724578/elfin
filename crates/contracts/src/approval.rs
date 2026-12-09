use corin::{CallContext, ErrorPayload};
use elfin_ir::{ApprovalRequest, ApprovalResponse};

#[corin::service(name = "approval", version = 1, envelope = "object")]
pub trait ApprovalContract {
    async fn decide(
        &self,
        ctx: CallContext,
        #[flatten] req: ApprovalRequest,
    ) -> std::result::Result<ApprovalResponse, ErrorPayload>;

    async fn allow_session_tool(
        &self,
        ctx: CallContext,
        session_id: String,
        tool_name: String,
    ) -> std::result::Result<bool, ErrorPayload>;

    async fn clear_session_rules(
        &self,
        ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<bool, ErrorPayload>;
}
