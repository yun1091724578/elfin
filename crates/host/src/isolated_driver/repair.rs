//! The private probe provides one bounded tool on the existing tools@1
//! contract. No path, command or source text is supplied by the model.
use super::checker::Fixed;
use corin::core::{
    BoxFuture, CallContext, CancelToken, Config, Ctx, ErrorPayload, Plugin, StreamSink,
};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_engine::{ApprovalDecision, ApprovalProvider, EngineResult, ToolCallContext};
use elfin_ir::{
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, ToolStreamFrame,
    TOOLS_SERVICE_KEY,
};
use serde_json::json;
use std::sync::Arc;

const NAME: &str = "set_fixture";
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Values {
    radix: u32,
    width: usize,
}

#[derive(Clone)]
pub(super) struct FixtureTool {
    checker: Arc<Fixed>,
    id: String,
    revoked: CancelToken,
}
impl FixtureTool {
    pub(super) fn new(checker: Arc<Fixed>, id: String, revoked: CancelToken) -> Self {
        Self {
            checker,
            id,
            revoked,
        }
    }
    fn parse(&self, id: &str, name: &str, value: Config) -> Option<Values> {
        if id != self.id || name != NAME || self.revoked.is_cancelled() {
            return None;
        }
        let v: Values = serde_json::from_value(value).ok()?;
        ((2..=36).contains(&v.radix) && v.width <= 32).then_some(v)
    }
}
impl ApprovalProvider for FixtureTool {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>> {
        let approved = !cancel.is_cancelled()
            && self
                .parse(&req.session_id, &req.tool_name, req.arguments)
                .is_some();
        Box::pin(async move {
            Ok(if approved {
                ApprovalDecision::Approve
            } else {
                ApprovalDecision::Deny {
                    reason: "outside fixture grant".into(),
                }
            })
        })
    }
}
impl Plugin for FixtureTool {
    fn name(&self) -> &str {
        "elfin-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.into()]
    }
    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
        let tool = self.clone();
        Box::pin(async move {
            ToolsContractService::provide(&ctx, Arc::new(tool))?;
            Ok(())
        })
    }
}
#[corin::service_impl]
impl ToolsContract for FixtureTool {
    async fn release_session(&self, _ctx: CallContext, _id: String) -> Result<(), ErrorPayload> {
        Ok(())
    }
    async fn list(&self, _ctx: CallContext) -> Result<Vec<ToolSpec>, ErrorPayload> {
        Ok(vec![ToolSpec::serial(ToolDefinition{name:NAME.into(),description:"Set RADIX and WIDTH in src/fixture.rs. parse requires decimal and render requires two digits.".into(),parameters:json!({"type":"object","additionalProperties":false,"required":["radix","width"],"properties":{"radix":{"type":"integer","minimum":2,"maximum":36},"width":{"type":"integer","minimum":0,"maximum":32}}}),strict:None})])
    }
    async fn execute(
        &self,
        ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> Result<ToolExecutionOutput, ErrorPayload> {
        let Some(v) = self.parse(
            req.session_id.as_deref().unwrap_or_default(),
            &req.name,
            req.arguments,
        ) else {
            return Err(ErrorPayload::new("invalid fixture request").with_certainty("not_executed"));
        };
        let cancel = CancelToken::link_all([ctx.cancel(), &self.revoked]);
        if !self.checker.clone().repair(v.radix, v.width, cancel).await {
            return Err(ErrorPayload::new("fixture write not confirmed")
                .with_certainty("unknown")
                .with_retry("never"));
        }
        Ok(ToolExecutionOutput::ok_text("fixture updated"))
    }
    async fn execute_stream(
        &self,
        ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> Result<(), ErrorPayload> {
        let output = self.execute(ctx, req).await?;
        let _ = sink.send(json!(ToolStreamFrame::Final { output })).await;
        sink.close();
        Ok(())
    }
}
