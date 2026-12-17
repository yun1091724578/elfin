//! Pure provider-error recovery state machine (bounded `ContextLengthExceeded` escalation,
//! image rejection fallback, and reasoning replay stripping).

use crate::policy::context::{context_byte_size, sanitize_context_for_recovery, PreparedContext};
use elfin_ir::{AssistantMessage, Context, ProviderErrorKind};

pub(crate) const MAX_OVERFLOW_RETRIES_HARD_CAP: u32 = 8;

pub(crate) const IMAGE_STRIP_NOTICE: &str = "<harness_notice kind=\"image_strip\">Provider rejected an attached image; images in this session were replaced with text placeholders.</harness_notice>";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryDecision {
    RetryOverflow { next_attempt: u32 },
    StripImages { notice: &'static str },
    StripReasoning,
    Fail,
}

pub(crate) struct RecoveryInput<'a> {
    pub kind: &'a ProviderErrorKind,
    pub message: &'a str,
    pub status: Option<u16>,
    pub provider_code: Option<&'a str>,
    pub partial: Option<&'a AssistantMessage>,
    pub budget_aborted: bool,
    pub overflow_attempt: u32,
    pub strip_images: bool,
    pub strip_reasoning: bool,
    pub has_reasoning_effort: bool,
}

pub(crate) fn classify_provider_error_recovery(
    input: &RecoveryInput<'_>,
    context: &mut Context,
) -> RecoveryDecision {
    let RecoveryInput {
        kind,
        message,
        status,
        provider_code,
        partial,
        budget_aborted,
        overflow_attempt,
        strip_images,
        strip_reasoning,
        has_reasoning_effort,
    } = *input;
    let empty_partial = partial.is_none_or(|p| p.content.is_empty());
    if !empty_partial || budget_aborted {
        return RecoveryDecision::Fail;
    }
    if *kind == ProviderErrorKind::ContextLengthExceeded
        && overflow_attempt < MAX_OVERFLOW_RETRIES_HARD_CAP
    {
        return RecoveryDecision::RetryOverflow {
            next_attempt: overflow_attempt.saturating_add(1),
        };
    }
    if !strip_images
        && matches!(
            *kind,
            ProviderErrorKind::BadRequest
                | ProviderErrorKind::Upstream { .. }
                | ProviderErrorKind::Protocol
        )
        && elfin_ir::error::is_image_input_rejected_fields(status, provider_code, message)
        && sanitize_context_for_recovery(context, true, false)
    {
        return RecoveryDecision::StripImages {
            notice: IMAGE_STRIP_NOTICE,
        };
    }
    if !strip_reasoning
        && *kind == ProviderErrorKind::BadRequest
        && elfin_ir::error::is_reasoning_replay_rejected_fields(status, provider_code, message)
    {
        let blocks_changed = sanitize_context_for_recovery(context, false, true);
        if blocks_changed || has_reasoning_effort {
            return RecoveryDecision::StripReasoning;
        }
    }
    RecoveryDecision::Fail
}

/// Verify strict wire-byte shrinkage on overflow retry and compute `(next_compaction_level, new_bytes)`.
pub(crate) fn settle_overflow_retry(
    base_compaction_level: u32,
    overflow_attempt: u32,
    prev_bytes: usize,
    prepared: &PreparedContext,
) -> Option<(u32, usize)> {
    let new_bytes = context_byte_size(&prepared.context);
    if new_bytes >= prev_bytes {
        return None;
    }
    let next_level = if prepared.new_checkpoint.is_some() {
        0
    } else {
        base_compaction_level.saturating_add(overflow_attempt)
    };
    Some((next_level, new_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{
        Api, CompactionCheckpoint, CompactionDecision, CompactionStage, ContentBlock, ImageContent,
        Message, StopReason, Usage, UserContent,
    };

    fn empty_ctx() -> Context {
        Context {
            system_prompt: None,
            messages: vec![Message::user_text("hi")],
            tools: Vec::new(),
            tool_choice: None,
        }
    }

    #[test]
    fn recovery_overflow_respects_hard_cap_and_partial_guard() {
        let mut ctx = empty_ctx();
        assert_eq!(
            classify_provider_error_recovery(
                &RecoveryInput {
                    kind: &ProviderErrorKind::ContextLengthExceeded,
                    message: "too long",
                    status: Some(400),
                    provider_code: None,
                    partial: None,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    strip_images: false,
                    strip_reasoning: false,
                    has_reasoning_effort: false,
                },
                &mut ctx,
            ),
            RecoveryDecision::RetryOverflow { next_attempt: 1 }
        );
        assert_eq!(
            classify_provider_error_recovery(
                &RecoveryInput {
                    kind: &ProviderErrorKind::ContextLengthExceeded,
                    message: "too long",
                    status: Some(400),
                    provider_code: None,
                    partial: None,
                    budget_aborted: false,
                    overflow_attempt: MAX_OVERFLOW_RETRIES_HARD_CAP,
                    strip_images: false,
                    strip_reasoning: false,
                    has_reasoning_effort: false,
                },
                &mut ctx,
            ),
            RecoveryDecision::Fail
        );
        let non_empty_partial = AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "partial".into(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 0,
        };
        assert_eq!(
            classify_provider_error_recovery(
                &RecoveryInput {
                    kind: &ProviderErrorKind::ContextLengthExceeded,
                    message: "too long",
                    status: Some(400),
                    provider_code: None,
                    partial: Some(&non_empty_partial),
                    budget_aborted: false,
                    overflow_attempt: 0,
                    strip_images: false,
                    strip_reasoning: false,
                    has_reasoning_effort: false,
                },
                &mut ctx,
            ),
            RecoveryDecision::Fail
        );
    }

    #[test]
    fn recovery_strips_images_and_reasoning_when_rejected() {
        let mut img_ctx = Context {
            system_prompt: None,
            messages: vec![Message::User {
                content: vec![UserContent::Image(ImageContent {
                    mime_type: "image/png".into(),
                    data: "abc".into(),
                    is_url: false,
                })],
                timestamp: 0,
                synthetic: false,
            }],
            tools: Vec::new(),
            tool_choice: None,
        };
        assert_eq!(
            classify_provider_error_recovery(
                &RecoveryInput {
                    kind: &ProviderErrorKind::BadRequest,
                    message: "image input not supported by this model",
                    status: Some(400),
                    provider_code: None,
                    partial: None,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    strip_images: false,
                    strip_reasoning: false,
                    has_reasoning_effort: false,
                },
                &mut img_ctx,
            ),
            RecoveryDecision::StripImages {
                notice: IMAGE_STRIP_NOTICE
            }
        );

        let mut think_ctx = Context {
            system_prompt: None,
            messages: vec![Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::Thinking {
                    thinking: "secret".into(),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                }],
                api: Api::OpenAiResponses,
                provider: "p".into(),
                model: "m".into(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 0,
            })],
            tools: Vec::new(),
            tool_choice: None,
        };
        assert_eq!(
            classify_provider_error_recovery(
                &RecoveryInput {
                    kind: &ProviderErrorKind::BadRequest,
                    message: "invalid signature in thinking block",
                    status: Some(400),
                    provider_code: None,
                    partial: None,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    strip_images: false,
                    strip_reasoning: false,
                    has_reasoning_effort: false,
                },
                &mut think_ctx,
            ),
            RecoveryDecision::StripReasoning
        );
    }

    #[test]
    fn settle_overflow_retry_checks_strict_shrink_and_resets_level_on_checkpoint() {
        let smaller = PreparedContext {
            context: Context {
                system_prompt: None,
                messages: vec![Message::user_text("ok")],
                tools: Vec::new(),
                tool_choice: None,
            },
            new_checkpoint: Some(CompactionCheckpoint {
                covered_until: 2,
                pruned_until: 2,
                summary: "sum".into(),
                created_at_ms: 1,
                folded_min_bytes: None,
            }),
            decision: CompactionDecision {
                stage: CompactionStage::HardCompact,
                cut_at: Some(2),
                tokens_before: 100,
                tokens_after: 10,
                heuristic_tokens_after: 10,
                compaction_level: 1,
                summarizer_degraded: false,
            },
            summarizer_usage: None,
        };
        assert_eq!(settle_overflow_retry(0, 1, 100, &smaller), Some((0, 2)));
        assert_eq!(settle_overflow_retry(0, 1, 2, &smaller), None);

        let no_cp = PreparedContext {
            new_checkpoint: None,
            ..smaller
        };
        assert_eq!(settle_overflow_retry(1, 2, 100, &no_cp), Some((3, 2)));
    }
}
