//! Shared run-scoped execution plan, mutable run state, and correlation scoping helper
//! (kept below `turn.rs`, `tool_phase.rs`, and `run/mod.rs` to preserve a strict intra-crate DAG).

use crate::budget::{BudgetGuard, SoftBudgetConfig};
use crate::error::EngineError;
use crate::event::EventSink;
use crate::policy::UsageCheckpoint;
use crate::run::cache_telemetry::PromptCacheTelemetry;
use crate::run::journal::SessionJournal;
use crate::run::settle::TurnDirective;
use crate::session::Clock;
use corin::core::scope_correlation;
use elfin_ir::{AssistantMessage, ToolChoice, TurnBudget, Usage, UserContent, WireStreamOptions};
use std::future::Future;
use std::time::Duration;

/// Immutable, frozen execution plan for a single run (ADR 0001 §2 Decision 1).
pub(crate) struct FrozenRunPlan {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) client_run_id: Option<String>,
    pub(crate) parent_run_id: Option<String>,
    pub(crate) provide_review_intent: bool,
    pub(crate) initial_input: Vec<UserContent>,
    pub(crate) resume: bool,
    pub(crate) read_only_mode: bool,
    pub(crate) model_alias: Option<String>,
    pub(crate) run_prompt: Option<crate::RunPrompt>,
    pub(crate) requested_system_prompt: Option<String>,
    pub(crate) default_system_prompt: Option<String>,
    pub(crate) tool_choice: Option<ToolChoice>,
    pub(crate) provider_options: WireStreamOptions,
    pub(crate) correlation_id: Option<String>,
    pub(crate) budget: TurnBudget,
    pub(crate) tool_timeout: Option<Duration>,
    pub(crate) store_timeout: Duration,
    pub(crate) cancel_grace: Duration,
    pub(crate) max_parallel_tools: usize,
    pub(crate) max_tool_output_bytes: usize,
    pub(crate) max_turn_tool_output_bytes: usize,
    pub(crate) max_tool_image_bytes: usize,
    pub(crate) soft_budget: SoftBudgetConfig,
    pub(crate) enable_convergence_notices: bool,
    pub(crate) restore_skills_after_compaction: bool,
}

pub(crate) struct RunState {
    pub(crate) budget: BudgetGuard,
    pub(crate) journal: SessionJournal,
    pub(crate) sink: EventSink,
    pub(crate) cumulative_usage: Usage,
    pub(crate) compaction_level: u32,
    pub(crate) model_context_window: Option<u32>,
    pub(crate) model_max_output_tokens: Option<u32>,
    pub(crate) model_reasoning: bool,
    pub(crate) model_omit_prior_turn_reasoning: bool,
    pub(crate) active_model_key: Option<String>,
    pub(crate) cached_request_fingerprint: Option<u64>,
    pub(crate) strip_images: bool,
    pub(crate) strip_reasoning: bool,
    pub(crate) usage_checkpoint: Option<UsageCheckpoint>,
    /// Most recent resolved compaction thresholds reported by `context@1` (ADR 0004 SSOT).
    pub(crate) last_compaction_thresholds: Option<elfin_ir::CompactionThresholds>,
    /// Fresh upstream prompt token count observed on the latest completed LLM turn in this run
    /// (independent of `usage_checkpoint` so `ephemeral_projection` or zero-usage responses never
    /// cause stale boundary-compaction bookings).
    pub(crate) last_turn_prompt_tokens: Option<usize>,
    pub(crate) cache_telemetry: PromptCacheTelemetry,
    pub(crate) consecutive_thinking_truncations: u32,
    pub(crate) pending_thinking_truncation_hint: Option<String>,
    pub(crate) cached_skill_restoration: Option<crate::policy::skills::CachedSkillRestoration>,
    /// Active [`elfin_ir::CheckpointOverlay::fingerprint`] attached to `messages[0]` on the most
    /// recent turn, tracked for `UsageCheckpoint` anchoring and KV-cache rewrite telemetry.
    pub(crate) active_overlay_fingerprint: Option<String>,
}

impl RunState {
    /// Classify a `SessionJournal` persistence failure uniformly: if the run was aborted
    /// (`Cancelled` or `WallTime`), append `<turn_aborted>` and flush any staged deltas
    /// (including completed `ToolResult`s) via `lifecycle_cancel` so no dangling `ToolCall`
    /// can ever remain, then return the corresponding abort `TurnDirective`. Otherwise return
    /// `TurnDirective::Failed`.
    pub(crate) async fn settle_journal_error(
        &mut self,
        error: EngineError,
        partial: Option<AssistantMessage>,
        clock: &dyn Clock,
    ) -> TurnDirective {
        if let Some(abort) = self.budget.check_abort() {
            self.journal
                .append_turn_aborted_best_effort(abort.turn_aborted_label(), clock)
                .await;
            return TurnDirective::from_abort(abort, partial);
        }
        TurnDirective::Failed { error, partial }
    }

    fn resolve_compaction_thresholds(
        &self,
        decision_thresholds: Option<elfin_ir::CompactionThresholds>,
    ) -> Option<elfin_ir::CompactionThresholds> {
        decision_thresholds
            .or(self.last_compaction_thresholds)
            .or_else(|| {
                self.model_context_window.filter(|&w| w > 0).map(|win| {
                    elfin_ir::derive_model_compaction_lines(win, self.model_max_output_tokens)
                        .into()
                })
            })
    }

    /// Update turn-boundary compaction state (`pending` / `suspended`) after `prepare_context`
    /// settles:
    /// - Consumes `context@1`'s resolved `CompactionThresholds` (ADR 0004 SSOT) rather than
    ///   duplicating budget overrides inside `engine@1`.
    /// - Reaching `<= satisfied_tokens` (`6/8`) clears both `pending` and `suspended` (re-arming).
    /// - When `decision.boundary_deferred` is `true` (e.g. an early turn had no older completed
    ///   turn before the protected newest turn yet), clears `pending` WITHOUT setting
    ///   `suspended = true`, so subsequent turns remain eligible for turn-boundary compaction.
    /// - Otherwise, consuming a pending boundary pass or running compaction while staying
    ///   `> satisfied_tokens` clears `pending` and sets `suspended = true` (keyed by active
    ///   model), preventing futile repeated boundary passes on uncompactable histories.
    pub(crate) fn reconcile_boundary_compaction_state(
        &mut self,
        decision: &elfin_ir::CompactionDecision,
    ) {
        if let Some(t) = decision.thresholds {
            self.last_compaction_thresholds = Some(t);
        }
        let Some(thresholds) = self.resolve_compaction_thresholds(decision.thresholds) else {
            return;
        };
        let Some(model_key) = self.active_model_key.as_deref().filter(|k| !k.is_empty()) else {
            return;
        };
        let mut rec = self.journal.recovery().clone();
        let before = rec.clone();

        if decision.tokens_after <= thresholds.satisfied_tokens {
            rec.clear_boundary_compaction();
        } else if decision.boundary_deferred {
            rec.clear_boundary_compaction_pending();
        } else if decision.stage != elfin_ir::CompactionStage::None
            || rec.is_boundary_compaction_pending(model_key)
        {
            rec.mark_boundary_compaction_suspended(model_key);
        }

        if rec != before {
            self.journal.set_recovery(rec);
        }
    }

    /// Book deferred turn-boundary compaction (iCode `BOUNDARY` mode) when a completed turn ended
    /// above `context@1`'s `force_tokens` (`7/8`) and boundary compaction is not currently
    /// suspended.
    pub(crate) fn book_boundary_compaction_if_needed(&mut self) {
        let Some(thresholds) = self.resolve_compaction_thresholds(None) else {
            return;
        };
        let Some(model_key) = self.active_model_key.as_deref().filter(|k| !k.is_empty()) else {
            return;
        };
        let measured = self.last_turn_prompt_tokens.unwrap_or(0);
        if measured <= thresholds.force_tokens {
            return;
        }
        let mut rec = self.journal.recovery().clone();
        if !rec.is_boundary_compaction_suspended(model_key)
            && !rec.is_boundary_compaction_pending(model_key)
        {
            rec.mark_boundary_compaction_pending(model_key);
            self.journal.set_recovery(rec);
        }
    }
}

pub(crate) async fn run_with_correlation<F, T>(correlation_id: Option<&str>, fut: F) -> T
where
    F: Future<Output = T>,
{
    match correlation_id {
        Some(cid) => scope_correlation(cid, fut).await,
        None => fut.await,
    }
}
