//! Pure provider-error recovery state machine (bounded `ContextLengthExceeded` escalation,
//! image rejection fallback, reasoning replay stripping, and mid-stream transient withdrawal retry).

use crate::budget::BudgetGuard;
use crate::policy::context::{context_byte_size, sanitize_context_for_recovery, PreparedContext};
use crate::session::SessionCoordinator;
use elfin_ir::{AssistantMessage, Context, ProviderErrorKind};
use std::time::Duration;

pub(crate) const MAX_OVERFLOW_RETRIES_HARD_CAP: u32 = 8;
pub(crate) const MAX_MID_STREAM_TRANSIENT_RETRIES: u32 = 2;
pub(crate) const MAX_MID_STREAM_RETRY_BACKOFF: Duration = Duration::from_secs(30);
pub(crate) const MIN_WALL_HEADROOM_FOR_TRANSIENT_RETRY: Duration = Duration::from_secs(5);

pub(crate) const IMAGE_STRIP_NOTICE: &str = "<harness_notice kind=\"image_strip\">Provider rejected an attached image; images in this session were replaced with text placeholders.</harness_notice>";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryDecision {
    RetryOverflow {
        next_attempt: u32,
    },
    RetryTransientMidStream {
        next_attempt: u32,
        backoff: Duration,
    },
    StripImages {
        notice: &'static str,
    },
    StripReasoning,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryBackoffOutcome {
    Ready,
    Cancelled,
    WallTimeExceeded,
    Steered,
}

pub(crate) const PREMATURE_STREAM_EOF: &str = "elfin.premature_stream_eof";

pub(crate) struct RecoveryInput<'a> {
    pub kind: &'a ProviderErrorKind,
    pub message: &'a str,
    pub status: Option<u16>,
    pub provider_code: Option<&'a str>,
    pub retry_after_ms: Option<u64>,
    pub partial: Option<&'a AssistantMessage>,
    pub answer_text_exposed: bool,
    pub tool_calls_observed: bool,
    pub budget_aborted: bool,
    pub overflow_attempt: u32,
    pub transient_retry_attempt: u32,
    pub remaining_wall_ms: Option<u64>,
    pub strip_images: bool,
    pub strip_reasoning: bool,
    pub has_reasoning_effort: bool,
}

/// Compute bounded exponential backoff for a mid-stream transient retry, honoring any server
/// `Retry-After` strictly (failing instead of retrying early or exceeding the cap) and checking
/// remaining run wall-time headroom.
pub(crate) fn compute_mid_stream_retry_backoff(
    next_attempt: u32,
    retry_after_ms: Option<u64>,
    remaining_wall_ms: Option<u64>,
) -> Option<Duration> {
    let shift = next_attempt.saturating_sub(1).min(4);
    let mut delay = Duration::from_secs(1u64 << shift).min(MAX_MID_STREAM_RETRY_BACKOFF);
    if let Some(ra_ms) = retry_after_ms {
        let ra = Duration::from_millis(ra_ms);
        if ra > MAX_MID_STREAM_RETRY_BACKOFF {
            return None;
        }
        delay = delay.max(ra);
    }
    if let Some(rem_ms) = remaining_wall_ms {
        let needed = delay.saturating_add(MIN_WALL_HEADROOM_FOR_TRANSIENT_RETRY);
        if Duration::from_millis(rem_ms) < needed {
            return None;
        }
    }
    Some(delay)
}

/// Sleep for `backoff` while racing cancel, wall-time deadline, and mid-turn user steer so
/// transient retry backoff never delays interruption.
pub(crate) async fn wait_mid_stream_retry_backoff(
    backoff: Duration,
    session_id: &str,
    coordinator: &SessionCoordinator,
    budget: &BudgetGuard,
) -> RetryBackoffOutcome {
    let can_steer = budget.can_continue_after_current_turn();
    let steer_notify = coordinator.steer_notify(session_id);
    let sleep = tokio::time::sleep(backoff);
    tokio::pin!(sleep);
    loop {
        if budget.is_cancelled() {
            return RetryBackoffOutcome::Cancelled;
        }
        if budget.is_wall_time_expired() {
            return RetryBackoffOutcome::WallTimeExceeded;
        }
        if can_steer && coordinator.has_pending_steer(session_id) {
            return RetryBackoffOutcome::Steered;
        }
        tokio::select! {
            biased;
            _ = budget.cancelled() => return RetryBackoffOutcome::Cancelled,
            _ = budget.wait_wall_deadline() => return RetryBackoffOutcome::WallTimeExceeded,
            _ = async {
                match (&steer_notify, can_steer) {
                    (Some(notify), true) => notify.notified().await,
                    _ => std::future::pending::<()>().await,
                }
            } => {
                if coordinator.has_pending_steer(session_id) {
                    return RetryBackoffOutcome::Steered;
                }
            }
            _ = &mut sleep => return RetryBackoffOutcome::Ready,
        }
    }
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
        retry_after_ms,
        partial,
        answer_text_exposed,
        tool_calls_observed,
        budget_aborted,
        overflow_attempt,
        transient_retry_attempt,
        remaining_wall_ms,
        strip_images,
        strip_reasoning,
        has_reasoning_effort,
    } = *input;
    let partial_has_answer_text = partial.is_some_and(|p| {
        p.content.iter().any(|b| {
            matches!(
                b,
                elfin_ir::ContentBlock::Text { text, .. } if !text.is_empty()
            )
        })
    });
    if budget_aborted || answer_text_exposed || partial_has_answer_text {
        return RecoveryDecision::Fail;
    }
    let empty_partial = partial.is_none_or(|p| p.content.is_empty());
    if !empty_partial {
        // Provider@1 never retries after emitting content downstream; engine@1 owns withdrawing
        // the uncommitted partial turn (`TurnWithdrawn`) and retrying transient stream drops
        // (e.g. Idle timeout mid-reasoning or upstream disconnect) before any tool executes.
        let thinking_eof = *kind == ProviderErrorKind::Protocol
            && provider_code == Some(PREMATURE_STREAM_EOF)
            && !tool_calls_observed
            && partial.is_some_and(|p| {
                p.content
                    .iter()
                    .all(|b| matches!(b, elfin_ir::ContentBlock::Thinking { .. }))
            });
        if transient_retry_attempt < MAX_MID_STREAM_TRANSIENT_RETRIES
            && (thinking_eof || kind.is_transient_transport_or_upstream(status))
        {
            let next_attempt = transient_retry_attempt.saturating_add(1);
            if let Some(backoff) =
                compute_mid_stream_retry_backoff(next_attempt, retry_after_ms, remaining_wall_ms)
            {
                return RecoveryDecision::RetryTransientMidStream {
                    next_attempt,
                    backoff,
                };
            }
        }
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

    fn replay_budget(ms: u64) -> BudgetGuard {
        BudgetGuard::new(
            elfin_ir::TurnBudget {
                max_wall_time_ms: Some(ms),
                ..Default::default()
            },
            corin::core::CancelToken::new(),
            BudgetGuard::resolve_wall_deadline(Some(ms)).unwrap(),
            Default::default(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn replay_wall_deadline_survives_backoff_and_late_wakeup() {
        let coordinator =
            SessionCoordinator::new(std::sync::Arc::new(|_, _| Box::pin(async { Ok(()) })));
        // Remaining windows from tool traces are synthetic inputs to recovery, not
        // evidence that any particular provider attempt actually retried.
        for ms in [811, 4129, 11966, 12591] {
            let mut budget = replay_budget(ms);
            budget.record_tool_dispatched();
            let deadline = budget.wall_deadline();
            let delay = compute_mid_stream_retry_backoff(1, None, Some(ms));
            assert_eq!(delay.is_some(), ms >= 6000);
            if let Some(delay) = delay {
                // Pressure between the retry decision and polling the backoff.
                tokio::time::advance(Duration::from_millis(ms - 100)).await;
                assert_eq!(
                    wait_mid_stream_retry_backoff(delay, "replay", &coordinator, &budget).await,
                    RetryBackoffOutcome::WallTimeExceeded
                );
            } else {
                tokio::time::advance(Duration::from_millis(ms)).await;
            }
            assert!(budget.is_wall_time_expired());
            assert_eq!(budget.wall_deadline(), deadline);
            assert_eq!(budget.tool_calls_executed(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn replay_cancel_during_retry_prevents_next_attempt() {
        let coordinator =
            SessionCoordinator::new(std::sync::Arc::new(|_, _| Box::pin(async { Ok(()) })));
        let budget = replay_budget(60_000);
        let started = tokio::time::Instant::now();
        let (outcome, ()) = tokio::join!(
            wait_mid_stream_retry_backoff(Duration::from_secs(2), "cancel", &coordinator, &budget),
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                budget.cancel_token().cancel();
            }
        );
        assert_eq!(outcome, RetryBackoffOutcome::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn pre_content_idle_is_not_retried_by_mid_stream_recovery() {
        let input = RecoveryInput {
            kind: &ProviderErrorKind::Timeout {
                phase: elfin_ir::TimeoutPhase::Idle,
            },
            message: "provider timeout during Idle",
            status: None,
            provider_code: None,
            retry_after_ms: None,
            partial: None,
            answer_text_exposed: false,
            tool_calls_observed: false,
            budget_aborted: false,
            overflow_attempt: 0,
            transient_retry_attempt: 0,
            remaining_wall_ms: Some(120_000),
            strip_images: false,
            strip_reasoning: false,
            has_reasoning_effort: true,
        };
        assert_eq!(
            classify_provider_error_recovery(&input, &mut empty_ctx()),
            RecoveryDecision::Fail
        );
    }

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
                    retry_after_ms: None,
                    partial: None,
                    answer_text_exposed: false,
                    tool_calls_observed: false,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    transient_retry_attempt: 0,
                    remaining_wall_ms: None,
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
                    retry_after_ms: None,
                    partial: None,
                    answer_text_exposed: false,
                    tool_calls_observed: false,
                    budget_aborted: false,
                    overflow_attempt: MAX_OVERFLOW_RETRIES_HARD_CAP,
                    transient_retry_attempt: 0,
                    remaining_wall_ms: None,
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
                    retry_after_ms: None,
                    partial: Some(&non_empty_partial),
                    answer_text_exposed: true,
                    tool_calls_observed: false,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    transient_retry_attempt: 0,
                    remaining_wall_ms: None,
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
                    retry_after_ms: None,
                    partial: None,
                    answer_text_exposed: false,
                    tool_calls_observed: false,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    transient_retry_attempt: 0,
                    remaining_wall_ms: None,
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
                    retry_after_ms: None,
                    partial: None,
                    answer_text_exposed: false,
                    tool_calls_observed: false,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    transient_retry_attempt: 0,
                    remaining_wall_ms: None,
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
                preserved_skills_frozen: None,
            }),
            decision: CompactionDecision {
                stage: CompactionStage::HardCompact,
                cut_at: Some(2),
                tokens_before: 100,
                tokens_after: 10,
                heuristic_tokens_after: 10,
                compaction_level: 1,
                summarizer_degraded: false,
                thresholds: None,
                boundary_deferred: false,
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

    #[test]
    fn recovery_retries_mid_stream_transient_errors_with_bounds_and_headroom() {
        let mut ctx = empty_ctx();
        let thinking_partial = AssistantMessage {
            content: vec![ContentBlock::Thinking {
                thinking: "reasoning...".into(),
                signature: None,
                item_id: None,
                is_summary: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Error,
            error_message: Some("idle timeout".into()),
            response_id: None,
            timestamp: 0,
        };
        // Mid-stream Timeout(Idle) triggers bounded withdrawal retry (attempt 1: 1s, attempt 2: 2s).
        let d1 = classify_provider_error_recovery(
            &RecoveryInput {
                kind: &ProviderErrorKind::Timeout {
                    phase: elfin_ir::TimeoutPhase::Idle,
                },
                message: "provider timeout during Idle",
                status: None,
                provider_code: None,
                retry_after_ms: None,
                partial: Some(&thinking_partial),
                answer_text_exposed: false,
                tool_calls_observed: false,
                budget_aborted: false,
                overflow_attempt: 0,
                transient_retry_attempt: 0,
                remaining_wall_ms: Some(120_000),
                strip_images: false,
                strip_reasoning: false,
                has_reasoning_effort: true,
            },
            &mut ctx,
        );
        assert_eq!(
            d1,
            RecoveryDecision::RetryTransientMidStream {
                next_attempt: 1,
                backoff: Duration::from_secs(1),
            }
        );
        // Server Retry-After is honored strictly and rejects values exceeding MAX_MID_STREAM_RETRY_BACKOFF.
        assert_eq!(
            compute_mid_stream_retry_backoff(1, Some(4_000), Some(60_000)),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            compute_mid_stream_retry_backoff(1, Some(60_000), Some(120_000)),
            None
        );
        // Insufficient remaining wall-time headroom fails cleanly without stalling.
        assert_eq!(compute_mid_stream_retry_backoff(1, None, Some(4_000)), None);
        // Retry cap exhausted -> Fail.
        let d_cap = classify_provider_error_recovery(
            &RecoveryInput {
                kind: &ProviderErrorKind::Network,
                message: "reset",
                status: None,
                provider_code: None,
                retry_after_ms: None,
                partial: Some(&thinking_partial),
                answer_text_exposed: false,
                tool_calls_observed: false,
                budget_aborted: false,
                overflow_attempt: 0,
                transient_retry_attempt: MAX_MID_STREAM_TRANSIENT_RETRIES,
                remaining_wall_ms: Some(120_000),
                strip_images: false,
                strip_reasoning: false,
                has_reasoning_effort: false,
            },
            &mut ctx,
        );
        assert_eq!(d_cap, RecoveryDecision::Fail);
        // Empty partial does NOT double-retry in engine (provider@1 already owns pre-content retries).
        let d_empty = classify_provider_error_recovery(
            &RecoveryInput {
                kind: &ProviderErrorKind::Timeout {
                    phase: elfin_ir::TimeoutPhase::Idle,
                },
                message: "idle",
                status: None,
                provider_code: None,
                retry_after_ms: None,
                partial: None,
                answer_text_exposed: false,
                tool_calls_observed: false,
                budget_aborted: false,
                overflow_attempt: 0,
                transient_retry_attempt: 0,
                remaining_wall_ms: Some(120_000),
                strip_images: false,
                strip_reasoning: false,
                has_reasoning_effort: false,
            },
            &mut ctx,
        );
        assert_eq!(d_empty, RecoveryDecision::Fail);
        let mut eof = RecoveryInput {
            kind: &ProviderErrorKind::Protocol,
            message: "early close",
            status: None,
            provider_code: Some(PREMATURE_STREAM_EOF),
            retry_after_ms: None,
            partial: Some(&thinking_partial),
            answer_text_exposed: false,
            tool_calls_observed: false,
            budget_aborted: false,
            overflow_attempt: 0,
            transient_retry_attempt: 0,
            remaining_wall_ms: Some(120_000),
            strip_images: false,
            strip_reasoning: false,
            has_reasoning_effort: true,
        };
        assert!(matches!(
            classify_provider_error_recovery(&eof, &mut ctx),
            RecoveryDecision::RetryTransientMidStream { .. }
        ));
        eof.tool_calls_observed = true;
        assert_eq!(
            classify_provider_error_recovery(&eof, &mut ctx),
            RecoveryDecision::Fail
        );
        eof.tool_calls_observed = false;
        eof.answer_text_exposed = true;
        assert_eq!(
            classify_provider_error_recovery(&eof, &mut ctx),
            RecoveryDecision::Fail
        );
        eof.answer_text_exposed = false;
        eof.transient_retry_attempt = MAX_MID_STREAM_TRANSIENT_RETRIES;
        assert_eq!(
            classify_provider_error_recovery(&eof, &mut ctx),
            RecoveryDecision::Fail
        );
        // TimeoutPhase::Total or Protocol error mid-stream must NOT retry.
        for non_retryable in [
            ProviderErrorKind::Timeout {
                phase: elfin_ir::TimeoutPhase::Total,
            },
            ProviderErrorKind::Protocol,
            ProviderErrorKind::Auth,
        ] {
            let d = classify_provider_error_recovery(
                &RecoveryInput {
                    kind: &non_retryable,
                    message: "fatal",
                    status: None,
                    provider_code: None,
                    retry_after_ms: None,
                    partial: Some(&thinking_partial),
                    answer_text_exposed: false,
                    tool_calls_observed: false,
                    budget_aborted: false,
                    overflow_attempt: 0,
                    transient_retry_attempt: 0,
                    remaining_wall_ms: Some(120_000),
                    strip_images: false,
                    strip_reasoning: false,
                    has_reasoning_effort: false,
                },
                &mut ctx,
            );
            assert_eq!(d, RecoveryDecision::Fail, "{non_retryable:?}");
        }
    }
}
