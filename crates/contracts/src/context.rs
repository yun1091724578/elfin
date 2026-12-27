use corin::core::{CancelToken, Ctx};
use corin::{CallContext, ErrorPayload};
use elfin_ir::{
    CheckpointOverlay, CompactionCheckpoint, ContextWireProfile, Message, ToolChoice,
    ToolDefinition, UsageCheckpoint,
};
use elfin_ir::{
    ContextEstimateRequest, ContextEstimateResponse, ContextOverflowRequest,
    ContextOverflowResponse, ContextPrepareRequest, ContextPrepareResponse,
};

/// Immutable input snapshot handed to context policies before each `provider@1` turn.
pub struct ContextView<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub turn: u32,
    pub model_alias: Option<&'a str>,
    pub model_context_window: Option<u32>,
    pub model_max_output_tokens: Option<u32>,
    pub model_reasoning: bool,
    pub summarizer_model: Option<&'a str>,
    pub system_prompt: Option<&'a str>,
    pub messages: &'a [Message],
    pub compaction_checkpoint: Option<&'a CompactionCheckpoint>,
    pub tools: &'a [ToolDefinition],
    pub tool_choice: Option<&'a ToolChoice>,
    pub compaction_level: u32,
    pub usage_checkpoint: Option<&'a UsageCheckpoint>,
    pub strip_images: bool,
    pub strip_reasoning: bool,
    pub live_wire_profile: Option<&'a ContextWireProfile>,
    pub checkpoint_overlay: Option<&'a CheckpointOverlay>,
    pub boundary_compaction: bool,
    pub ctx: &'a Ctx,
    pub cancel: &'a CancelToken,
}

impl<'a> ContextView<'a> {
    /// Borrow a [`ContextPrepareRequest`] into a [`ContextView`], forwarding all model
    /// capabilities, summarizer hints, and strip-aware calibration flags faithfully.
    pub fn from_request(
        req: &'a ContextPrepareRequest,
        ctx: &'a Ctx,
        cancel: &'a CancelToken,
    ) -> Self {
        Self {
            session_id: &req.session_id,
            run_id: &req.run_id,
            turn: req.turn,
            model_alias: req.model_alias.as_deref(),
            model_context_window: req.model_context_window,
            model_max_output_tokens: req.model_max_output_tokens,
            model_reasoning: req.model_reasoning,
            summarizer_model: req.summarizer_model.as_deref(),
            system_prompt: req.system_prompt.as_deref(),
            messages: &req.messages,
            compaction_checkpoint: req.compaction_checkpoint.as_ref(),
            tools: &req.tools,
            tool_choice: req.tool_choice.as_ref(),
            compaction_level: req.compaction_level,
            usage_checkpoint: req.usage_checkpoint.as_ref(),
            strip_images: req.strip_images,
            strip_reasoning: req.strip_reasoning,
            live_wire_profile: req.live_wire_profile.as_ref(),
            checkpoint_overlay: req.checkpoint_overlay.as_ref(),
            boundary_compaction: req.boundary_compaction,
            ctx,
            cancel,
        }
    }
    pub fn to_request(&self) -> ContextPrepareRequest {
        ContextPrepareRequest {
            session_id: self.session_id.to_string(),
            run_id: self.run_id.to_string(),
            turn: self.turn,
            model_alias: self.model_alias.map(str::to_string),
            model_context_window: self.model_context_window,
            model_max_output_tokens: self.model_max_output_tokens,
            model_reasoning: self.model_reasoning,
            summarizer_model: self.summarizer_model.map(str::to_string),
            system_prompt: self.system_prompt.map(str::to_string),
            messages: self.messages.to_vec(),
            compaction_checkpoint: self.compaction_checkpoint.cloned(),
            tools: self.tools.to_vec(),
            tool_choice: self.tool_choice.cloned(),
            compaction_level: self.compaction_level,
            usage_checkpoint: self.usage_checkpoint.cloned(),
            strip_images: self.strip_images,
            strip_reasoning: self.strip_reasoning,
            live_wire_profile: self.live_wire_profile.cloned(),
            checkpoint_overlay: self.checkpoint_overlay.cloned(),
            boundary_compaction: self.boundary_compaction,
        }
    }
}

#[corin::service(name = "context", version = 1, envelope = "object", native = true)]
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
