use corin::{CallContext, ErrorPayload};
use elfin_ir::{HookRunOutcome, HookRunRequest, HookStatus, HookTrustResult};

#[corin::service(name = "hooks", version = 1, envelope = "object", native = true)]
pub trait HookContract {
    async fn run(
        &self,
        ctx: CallContext,
        #[flatten] req: HookRunRequest,
    ) -> std::result::Result<HookRunOutcome, ErrorPayload>;

    async fn status(&self, ctx: CallContext) -> std::result::Result<HookStatus, ErrorPayload>;

    async fn trust_project(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<HookTrustResult, ErrorPayload>;

    async fn revoke_project(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<HookTrustResult, ErrorPayload>;
}
