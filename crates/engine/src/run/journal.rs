//! Single authoritative history write outlet (`SessionJournal`) for an active run.
//!
//! Encapsulates:
//! - Loading the authoritative [`SessionRecord`], freezing the run's `system_prompt`, and
//!   automatically repairing trailing orphan `ToolCall`s left behind by an abrupt process crash or
//!   failed abort flush (`[TOOL_OUTCOME_UNKNOWN]` + `<turn_aborted reason="recovered_crash">`);
//! - O(delta) optimistic-CAS appends via [`SessionStore::append_with_ctx`] bounded by cooperative
//!   cancellation and `store_timeout` (pure append-only, zero store-side rollbacks);
//! - Atomic commit + in-memory rollback on failed store appends (including restoring drained
//!   steers to `failed_steers` so user text is never silently dropped).

use crate::budget::BudgetGuard;
use crate::error::{EngineError, EngineResult};
use crate::run::route::{collect_message_tool_call_ids, strip_incomplete_tool_calls};
use crate::session::{
    Clock, SessionAppend, SessionCoordinator, SessionRecord, SessionStore, StoreCallCtx,
};
use crate::tools::{make_not_started_result, PendingCall, TOOL_OUTCOME_UNKNOWN_PREFIX};
use corin::core::CancelToken;
use elfin_ir::{
    messages_prefix_fingerprint, AssistantMessage, CompactionCheckpoint, ContentBlock, Message,
    SessionRecoveryState, ToolResultMessage, UsageCheckpoint, UserContent,
};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct SessionJournal {
    session_id: String,
    store: Arc<dyn SessionStore>,
    coordinator: Arc<SessionCoordinator>,
    lifecycle_cancel: CancelToken,
    store_timeout: Duration,
    record: SessionRecord,
    effective_system_prompt: Option<String>,
    persisted_version: u64,
    persisted_len: usize,
    system_prompt_dirty: bool,
    compaction_dirty: bool,
    usage_checkpoint_dirty: bool,
    recovery_dirty: bool,
    used_tool_call_ids: HashSet<String>,
    cached_prefix_fp: Option<(usize, u64)>,
    last_committed_assistant: Option<AssistantMessage>,
    failed_steers: Vec<Vec<UserContent>>,
    // Ephemeral only. Neither journal compaction nor loaded sessions can supply intent.
    pub(crate) review_intent: Option<elfin_ir::ReviewIntent>,
}

impl SessionJournal {
    pub(crate) fn new(
        session_id: String,
        store: Arc<dyn SessionStore>,
        coordinator: Arc<SessionCoordinator>,
        lifecycle_cancel: CancelToken,
        store_timeout: Duration,
    ) -> Self {
        Self {
            session_id,
            store,
            coordinator,
            lifecycle_cancel,
            store_timeout,
            record: SessionRecord::default(),
            effective_system_prompt: None,
            persisted_version: 0,
            persisted_len: 0,
            system_prompt_dirty: false,
            compaction_dirty: false,
            usage_checkpoint_dirty: false,
            recovery_dirty: false,
            used_tool_call_ids: HashSet::new(),
            cached_prefix_fp: None,
            last_committed_assistant: None,
            failed_steers: Vec::new(),
            review_intent: None,
        }
    }

    fn call_ctx_for_budget(&self, budget: &BudgetGuard) -> EngineResult<StoreCallCtx> {
        if budget.check_abort().is_some() {
            return Err(EngineError::cancelled(
                "session store operation aborted by run cancellation or wall-time budget",
            ));
        }
        Ok(StoreCallCtx::new(
            budget.cancel_token().clone(),
            Some(budget.effective_store_timeout(self.store_timeout)),
        ))
    }

    /// Load persisted session state, freeze the effective `system_prompt` for this run, and repair
    /// any trailing orphan `ToolCall` left unclosed by a prior process crash or failed abort flush.
    pub(crate) async fn load(
        &mut self,
        requested_system_prompt: Option<&String>,
        default_system_prompt: Option<&String>,
        budget: &BudgetGuard,
        clock: &dyn Clock,
    ) -> EngineResult<()> {
        let store_ctx = self.call_ctx_for_budget(budget)?;
        let loaded = match self.store.load_with_ctx(&self.session_id, &store_ctx).await {
            Ok(Some(rec)) => rec,
            Ok(None) => SessionRecord::default(),
            Err(mut err) => {
                err.message = format!("failed to load session: {}", err.message);
                return Err(err);
            }
        };
        self.persisted_version = loaded.version;
        self.persisted_len = loaded.messages.len();
        self.effective_system_prompt = requested_system_prompt
            .cloned()
            .or_else(|| loaded.system_prompt.clone())
            .or_else(|| default_system_prompt.cloned());
        self.system_prompt_dirty = self.effective_system_prompt != loaded.system_prompt;
        self.record = loaded;
        if self.record.version == 0 && self.record.instance.is_none() {
            self.record.instance = Some(SessionRecord::new_instance());
        }
        if self.system_prompt_dirty {
            self.invalidate_usage_checkpoint();
        }
        self.record.system_prompt = self.effective_system_prompt.clone();
        self.repair_trailing_orphan_tool_calls(clock);
        self.rebuild_used_tool_call_ids();
        self.cached_prefix_fp = None;
        Ok(())
    }

    fn rebuild_used_tool_call_ids(&mut self) {
        self.used_tool_call_ids.clear();
        for msg in &self.record.messages {
            collect_message_tool_call_ids(msg, &mut self.used_tool_call_ids);
        }
    }

    /// If a prior run crashed after persisting an `Assistant(ToolCall)` message but before its
    /// `ToolResult` batch was persisted, append synthetic `[TOOL_OUTCOME_UNKNOWN]` results plus a
    /// `<turn_aborted reason="recovered_crash">` marker so history satisfies strict 1:1 pairing.
    fn repair_trailing_orphan_tool_calls(&mut self, clock: &dyn Clock) {
        let msgs = &self.record.messages;
        if msgs.is_empty() {
            return;
        }
        let mut tail_start = msgs.len();
        let mut answered: HashSet<String> = HashSet::new();
        while tail_start > 0 {
            if let Message::ToolResult(tr) = &msgs[tail_start - 1] {
                answered.insert(tr.tool_call_id.clone());
                tail_start -= 1;
            } else {
                break;
            }
        }
        if tail_start == 0 {
            return;
        }
        let missing: Vec<(String, String)> = match &msgs[tail_start - 1] {
            Message::Assistant(asst) => asst
                .content
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::ToolCall {
                        id,
                        name,
                        incomplete: false,
                        ..
                    } if !answered.contains(id) => Some((id.clone(), name.clone())),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        if missing.is_empty() {
            return;
        }
        for (id, name) in missing {
            self.record
                .messages
                .push(Message::ToolResult(ToolResultMessage::new(
                    id,
                    name,
                    vec![UserContent::text(format!(
                        "{TOOL_OUTCOME_UNKNOWN_PREFIX} recovered after unexpected process interruption before tool result was persisted; verify current state before retrying"
                    ))],
                    true,
                    clock.now_ms(),
                )));
        }
        self.record.messages.push(Message::synthetic_user_text(
            "<turn_aborted reason=\"recovered_crash\">Previous turn ended unexpectedly before all tool results were persisted. Any tool marked TOOL_OUTCOME_UNKNOWN may have partially executed; verify current state before continuing.</turn_aborted>",
            clock.now_ms(),
        ));
    }

    fn invalidate_usage_checkpoint(&mut self) {
        self.usage_checkpoint_dirty |= self.record.usage_checkpoint.take().is_some();
    }

    pub(crate) fn refresh_prompt(&mut self, prompt: String) {
        if self.effective_system_prompt.as_ref() != Some(&prompt) {
            self.invalidate_usage_checkpoint();
            self.effective_system_prompt = Some(prompt.clone());
            self.record.system_prompt = Some(prompt);
            self.system_prompt_dirty = true;
        }
    }

    pub(crate) fn instance(&self) -> Option<u64> {
        self.record.instance
    }

    pub(crate) fn messages(&self) -> &[Message] {
        &self.record.messages
    }

    pub(crate) fn used_tool_call_ids(&self) -> &HashSet<String> {
        &self.used_tool_call_ids
    }

    /// Cached FNV-1a fingerprint over `self.record.messages` (avoids re-hashing unchanged
    /// prefixes across overflow/recovery retries within the same turn).
    pub(crate) fn messages_prefix_fingerprint(&mut self) -> u64 {
        let len = self.record.messages.len();
        if let Some((cached_len, fp)) = self.cached_prefix_fp {
            if cached_len == len {
                return fp;
            }
        }
        let fp = messages_prefix_fingerprint(&self.record.messages);
        self.cached_prefix_fp = Some((len, fp));
        fp
    }

    pub(crate) fn recovery(&self) -> &SessionRecoveryState {
        &self.record.recovery
    }

    pub(crate) fn set_recovery(&mut self, recovery: SessionRecoveryState) {
        if self.record.recovery != recovery {
            self.record.recovery = recovery;
            self.recovery_dirty = true;
        }
    }

    pub(crate) fn has_synthetic_notice(&self, notice: &str) -> bool {
        self.record.messages.iter().any(|m| {
            matches!(
                m,
                Message::User {
                    synthetic: true,
                    content,
                    ..
                } if content
                    .iter()
                    .any(|c| matches!(c, UserContent::Text { text } if text == notice))
            )
        })
    }

    pub(crate) fn compaction(&self) -> Option<&CompactionCheckpoint> {
        self.record.compaction.as_ref()
    }

    /// Stage a newly generated compaction checkpoint in memory so subsequent turns immediately
    /// project from the frozen prefix and the next CAS `flush_delta` persists it atomically.
    pub(crate) fn stage_compaction_checkpoint(&mut self, checkpoint: CompactionCheckpoint) {
        self.record.compaction = Some(checkpoint);
        self.compaction_dirty = true;
    }

    pub(crate) fn effective_system_prompt(&self) -> Option<String> {
        self.effective_system_prompt.clone()
    }

    pub(crate) fn last_committed_assistant(&self) -> Option<AssistantMessage> {
        self.last_committed_assistant.clone()
    }

    pub(crate) fn take_failed_steers(&mut self) -> Vec<Vec<UserContent>> {
        std::mem::take(&mut self.failed_steers)
    }

    /// Stage the initial user turn in memory without touching `SessionStore` yet so Turn-1
    /// pre-commit provider errors remain pure append-only with zero rollback mutations.
    pub(crate) fn stage_user_input(&mut self, content: Vec<UserContent>, timestamp: u64) {
        self.record
            .messages
            .push(Message::user_content(content, timestamp));
        self.cached_prefix_fp = None;
    }

    /// Stage a synthetic user notice (e.g. non-tool-turn fallback reminder) in memory; persisted
    /// atomically on the turn's next `flush_delta` so subsequent turns preserve prefix identity.
    pub(crate) fn stage_synthetic_user_text(&mut self, text: String, timestamp: u64) {
        self.record
            .messages
            .push(Message::synthetic_user_text(text, timestamp));
        self.cached_prefix_fp = None;
    }

    /// Attach an internal harness notice (`<budget_notice>`, `<convergence_notice>`) to the
    /// trailing UNCOMMITTED `ToolResult` (`index >= persisted_len`) BEFORE it is persisted to
    /// `SessionStore` or sent to `provider@1`.
    ///
    /// Keeping runtime reminders on `ToolResult.context_blocks` avoids injecting a mid-loop wire
    /// `role: "user"` message, which would otherwise advance `last_wire_user_pos`, strip all prior
    /// `reasoning_content`, and invalidate 100% of DeepSeek/Moonshot KV-Cache prefixes.
    pub(crate) fn append_context_block_to_staged_tool_result(&mut self, block: String) -> bool {
        if self.record.messages.len() <= self.persisted_len {
            return false;
        }
        if let Some(Message::ToolResult(tr)) = self.record.messages.last_mut() {
            tr.context_blocks.push(block);
            self.cached_prefix_fp = None;
            return true;
        }
        false
    }

    /// Commit an assistant message into history and flush all staged deltas to `SessionStore`.
    pub(crate) async fn commit_and_persist_assistant(
        &mut self,
        msg: AssistantMessage,
        budget: &BudgetGuard,
    ) -> EngineResult<()> {
        let prev_len = self.record.messages.len();
        let prev_last = self.last_committed_assistant.clone();
        self.commit_assistant_in_memory(msg);
        if let Err(err) = self.flush_delta(budget).await {
            self.record.messages.truncate(prev_len);
            self.rebuild_used_tool_call_ids();
            self.cached_prefix_fp = None;
            self.last_committed_assistant = prev_last;
            return Err(err);
        }
        Ok(())
    }

    /// Persist a truncated-tool recovery batch (non-empty assistant prefix + `[TOOL_NOT_STARTED]`
    /// results + `<tool_call_truncated>` marker + drained steers) atomically via a single CAS
    /// append. On failure, rolls back in-memory messages and preserves drained steers.
    pub(crate) async fn commit_truncated_recovery(
        &mut self,
        mut assistant_msg: AssistantMessage,
        complete_calls: &[PendingCall],
        incomplete_names: &[String],
        steers: Vec<Vec<UserContent>>,
        clock: &dyn Clock,
        budget: &BudgetGuard,
    ) -> EngineResult<(Vec<ToolResultMessage>, Vec<Message>)> {
        let prev_len = self.record.messages.len();
        let prev_last = self.last_committed_assistant.clone();

        strip_incomplete_tool_calls(&mut assistant_msg);
        if !assistant_msg.content.is_empty() {
            self.commit_assistant_in_memory(assistant_msg);
        }

        let mut synthetic_results = Vec::with_capacity(complete_calls.len());
        for call in complete_calls {
            let res = make_not_started_result(
                call,
                "response truncated by max_tokens (StopReason::Length); split or shorten tool calls and retry",
                clock,
            );
            self.record.messages.push(Message::ToolResult(res.clone()));
            synthetic_results.push(res);
        }

        if !incomplete_names.is_empty() {
            let names_joined = incomplete_names.join(", ");
            self.record.messages.push(Message::synthetic_user_text(
                format!(
                    "<tool_call_truncated>Your previous output hit max_tokens and truncated tool call(s): {names_joined}. No truncated tools were executed. Please split or shorten your arguments and retry.</tool_call_truncated>"
                ),
                clock.now_ms(),
            ));
        }

        if !steers.is_empty() {
            self.review_intent = None;
        }
        let mut appended_steers = Vec::with_capacity(steers.len());
        for content in &steers {
            let msg = Message::user_content(content.clone(), clock.now_ms());
            self.record.messages.push(msg.clone());
            appended_steers.push(msg);
        }

        if let Err(err) = self.flush_delta(budget).await {
            self.record.messages.truncate(prev_len);
            self.rebuild_used_tool_call_ids();
            self.cached_prefix_fp = None;
            self.last_committed_assistant = prev_last;
            self.failed_steers.extend(steers);
            return Err(err);
        }
        self.cached_prefix_fp = None;

        Ok((synthetic_results, appended_steers))
    }

    /// Stage ordered tool results in memory (to be flushed alongside steers or `<turn_aborted>`).
    pub(crate) fn stage_tool_results(&mut self, results: Vec<ToolResultMessage>) {
        if !results.is_empty() {
            self.cached_prefix_fp = None;
        }
        for res in results {
            self.record.messages.push(Message::ToolResult(res));
        }
    }

    /// Append drained steers and persist all staged deltas. On persistence failure, rolls back the
    /// steers pushed in this call and preserves them in `failed_steers`.
    pub(crate) async fn apply_steers(
        &mut self,
        steers: Vec<Vec<UserContent>>,
        clock: &dyn Clock,
        budget: &BudgetGuard,
    ) -> EngineResult<Vec<Message>> {
        if steers.is_empty() {
            self.flush_delta(budget).await?;
            return Ok(Vec::new());
        }
        let prev_len = self.record.messages.len();
        self.review_intent = None;
        let mut appended = Vec::with_capacity(steers.len());
        for content in &steers {
            let msg = Message::user_content(content.clone(), clock.now_ms());
            self.record.messages.push(msg.clone());
            appended.push(msg);
        }
        if let Err(err) = self.flush_delta(budget).await {
            self.record.messages.truncate(prev_len);
            self.cached_prefix_fp = None;
            self.failed_steers.extend(steers);
            return Err(err);
        }
        self.cached_prefix_fp = None;
        Ok(appended)
    }

    /// Best-effort append `<turn_aborted>` marker and flush pending deltas before settling an
    /// aborted run. Uses `lifecycle_cancel` + bounded terminal timeout rather than the already
    /// cancelled `run_cancel` so abort markers persist reliably without deadlocking `App::close()`.
    pub(crate) async fn append_turn_aborted_best_effort(
        &mut self,
        reason: &str,
        clock: &dyn Clock,
    ) {
        self.record.messages.push(Message::synthetic_user_text(
            format!(
                "<turn_aborted reason=\"{reason}\">Previous turn was interrupted before completion. Any tool marked TOOL_OUTCOME_UNKNOWN may have partially executed; verify current state before continuing.</turn_aborted>"
            ),
            clock.now_ms(),
        ));
        self.flush_delta_terminal_best_effort().await;
    }

    /// Best-effort terminal flush for staged deltas (e.g. persisting Turn-1 user input when a
    /// budget circuit breaker trips after the model already completed a turn).
    pub(crate) async fn flush_delta_terminal_best_effort(&mut self) {
        let store_ctx = StoreCallCtx::terminal(&self.lifecycle_cancel);
        let _ = self.flush_delta_with_ctx(&store_ctx).await;
    }

    /// Best-effort terminal metadata-only flush for `recovery_dirty` (and any matching invalidated
    /// `usage_checkpoint`) when a run terminates without committing new messages (e.g. a recovery
    /// retry failed with cost cap, overflow exhaustion, or 429/5xx). Never flushes uncommitted
    /// staged messages, preserving pure deferred append-only Turn-1 failure semantics.
    pub(crate) async fn flush_recovery_terminal_best_effort(&mut self) {
        if !self.recovery_dirty {
            return;
        }
        let delta = SessionAppend {
            instance: self.record.instance,
            set_system_prompt: None,
            messages: Vec::new(),
            set_compaction: None,
            set_usage_checkpoint: self
                .usage_checkpoint_dirty
                .then(|| self.record.usage_checkpoint.clone()),
            set_recovery: Some(self.record.recovery.clone()),
        };
        let store_ctx = StoreCallCtx::terminal(&self.lifecycle_cancel);
        if let Ok(new_version) = self
            .store
            .append_with_ctx(&self.session_id, self.persisted_version, delta, &store_ctx)
            .await
        {
            self.persisted_version = new_version;
            self.recovery_dirty = false;
            self.usage_checkpoint_dirty = false;
            self.coordinator.mark_session_persisted(&self.session_id);
        }
    }

    pub(crate) fn usage_checkpoint(&self) -> Option<&UsageCheckpoint> {
        self.record.usage_checkpoint.as_ref()
    }

    pub(crate) fn set_usage_checkpoint(&mut self, uc: Option<UsageCheckpoint>) {
        if self.record.usage_checkpoint != uc {
            self.record.usage_checkpoint = uc;
            self.usage_checkpoint_dirty = true;
        }
    }

    /// Flush uncommitted delta `[persisted_len..]` + optional `system_prompt`/`compaction`/`usage_checkpoint` via CAS.
    pub(crate) async fn flush_delta(&mut self, budget: &BudgetGuard) -> EngineResult<()> {
        let store_ctx = self.call_ctx_for_budget(budget)?;
        self.flush_delta_with_ctx(&store_ctx).await
    }

    async fn flush_delta_with_ctx(&mut self, store_ctx: &StoreCallCtx) -> EngineResult<()> {
        let new_msgs = self.record.messages[self.persisted_len..].to_vec();
        let set_system_prompt = if self.system_prompt_dirty {
            Some(self.effective_system_prompt.clone())
        } else {
            None
        };
        let set_compaction = if self.compaction_dirty {
            Some(self.record.compaction.clone())
        } else {
            None
        };
        let set_usage_checkpoint = if self.usage_checkpoint_dirty {
            Some(self.record.usage_checkpoint.clone())
        } else {
            None
        };
        let set_recovery = if self.recovery_dirty {
            Some(self.record.recovery.clone())
        } else {
            None
        };
        if new_msgs.is_empty()
            && set_system_prompt.is_none()
            && set_compaction.is_none()
            && set_usage_checkpoint.is_none()
            && set_recovery.is_none()
        {
            return Ok(());
        }
        let delta = SessionAppend {
            instance: self.record.instance,
            set_system_prompt,
            messages: new_msgs,
            set_compaction,
            set_usage_checkpoint,
            set_recovery,
        };
        let new_version = self
            .store
            .append_with_ctx(&self.session_id, self.persisted_version, delta, store_ctx)
            .await
            .map_err(|err| {
                EngineError::new(
                    err.kind,
                    format!("failed to persist session state: {}", err.message),
                )
            })?;
        self.persisted_version = new_version;
        self.persisted_len = self.record.messages.len();
        self.system_prompt_dirty = false;
        self.compaction_dirty = false;
        self.usage_checkpoint_dirty = false;
        self.recovery_dirty = false;
        self.coordinator.mark_session_persisted(&self.session_id);
        Ok(())
    }

    fn commit_assistant_in_memory(&mut self, msg: AssistantMessage) {
        self.last_committed_assistant = Some(msg.clone());
        let wrapped = Message::Assistant(msg);
        collect_message_tool_call_ids(&wrapped, &mut self.used_tool_call_ids);
        self.record.messages.push(wrapped);
        self.cached_prefix_fp = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::InMemorySessionStore;

    #[test]
    fn refresh_prompt_preserves_compaction_checkpoint_while_invalidating_usage_checkpoint() {
        let mut journal = SessionJournal::new(
            "s1".to_string(),
            Arc::new(InMemorySessionStore::new()),
            Arc::new(SessionCoordinator::new(Arc::new(|_, _| {
                Box::pin(async { Ok(()) })
            }))),
            CancelToken::new(),
            Duration::from_secs(5),
        );
        journal.effective_system_prompt = Some("prompt v1".to_string());
        journal.record.system_prompt = Some("prompt v1".to_string());
        journal.record.compaction = Some(CompactionCheckpoint {
            covered_until: 4,
            pruned_until: 4,
            summary: "kept summary".to_string(),
            created_at_ms: 100,
            folded_min_bytes: None,
        });
        journal.record.usage_checkpoint = Some(UsageCheckpoint {
            measured_prompt_tokens: 1000,
            heuristic_prompt_tokens: 0,
            authoritative_len: 4,
            covered_until: 4,
            pruned_until: 4,
            compaction_level: 0,
            request_fingerprint: 1,
            prefix_fingerprint: 2,
        });

        journal.refresh_prompt("prompt v2".to_string());

        assert!(
            journal.compaction().is_some(),
            "compaction checkpoint must survive system_prompt updates"
        );
        assert!(
            journal.usage_checkpoint().is_none(),
            "usage checkpoint must be invalidated when system_prompt changes"
        );
    }
}
