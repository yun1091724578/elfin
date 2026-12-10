use corin::{CallContext, ErrorPayload};
use elfin_ir::{
    ClearSessionRulesRequest, GrantRuleRequest, PermissionCheckRequest, PermissionDecision,
    PermissionRuleSummary,
};

#[corin::service(name = "permission", version = 1, envelope = "object")]
pub trait PermissionContract {
    async fn evaluate(
        &self,
        ctx: CallContext,
        #[flatten] req: PermissionCheckRequest,
    ) -> std::result::Result<PermissionDecision, ErrorPayload>;

    async fn grant_rule(
        &self,
        ctx: CallContext,
        #[flatten] req: GrantRuleRequest,
    ) -> std::result::Result<String, ErrorPayload>;

    async fn clear_session_rules(
        &self,
        ctx: CallContext,
        #[flatten] req: ClearSessionRulesRequest,
    ) -> std::result::Result<bool, ErrorPayload>;

    async fn list_rules(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<Vec<PermissionRuleSummary>, ErrorPayload>;
}
