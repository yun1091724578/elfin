//! Single authoritative history write outlet (`SessionJournal`) for an active run.
//!
//! Encapsulates:
//! - Loading the authoritative [`SessionRecord`] and freezing the run's `system_prompt`;
//! - O(delta) optimistic-CAS appends via [`SessionStore::append`] (pure append-only, zero
//!   store-side rollbacks);
//! - Atomic commit + in-memory rollback on failed store appends (including restoring drained
//!   steers to `failed_steers` so user text is never silently dropped).

use crate::error::{EngineError, EngineResult};
use crate::run::route::strip_incomplete_tool_calls;
use crate::session::{Clock, SessionAppend, SessionCoordinator, SessionRecord, SessionStore};
use crate::tools::{make_not_started_result, PendingCall};
use cordis_agent_ir::{AssistantMessage, Message, ToolResultMessage, UserContent};
use std::sync::Arc;

pub(crate) struct SessionJournal {
    session_id: String,
    store: Arc<dyn SessionStore>,
    coordinator: Arc<SessionCoordinator>,
    record: SessionRecord,
    effective_system_prompt: Option<String>,
    persisted_version: u64,
    persisted_len: usize,
    system_prompt_dirty: bool,
    last_committed_assistant: Option<AssistantMessage>,
    failed_steers: Vec<Vec<UserContent>>,
}

impl SessionJournal {
    pub(crate) fn new(
        session_id: String,
        store: Arc<dyn SessionStore>,
        coordinator: Arc<SessionCoordinator>,
    ) -> Self {
        Self {
            session_id,
            store,
            coordinator,
            record: SessionRecord::default(),
            effective_system_prompt: None,
            persisted_version: 0,
            persisted_len: 0,
            system_prompt_dirty: false,
            last_committed_assistant: None,
            failed_steers: Vec::new(),
        }
    }

    /// Load persisted session state and freeze the effective `system_prompt` for this run.
    pub(crate) async fn load(
        &mut self,
        requested_system_prompt: Option<&String>,
        default_system_prompt: Option<&String>,
    ) -> EngineResult<()> {
        let loaded = match self.store.load(&self.session_id).await {
            Ok(Some(rec)) => rec,
            Ok(None) => SessionRecord::default(),
            Err(err) => {
                return Err(EngineError::new(
                    err.kind,
                    format!("failed to load session: {}", err.message),
                ));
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
        self.record.system_prompt = self.effective_system_prompt.clone();
        Ok(())
    }

    pub(crate) fn messages(&self) -> &[Message] {
        &self.record.messages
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
    /// failures remain pure append-only with zero rollback mutations.
    pub(crate) fn stage_user_input(&mut self, content: Vec<UserContent>, timestamp: u64) {
        self.record
            .messages
            .push(Message::User { content, timestamp });
    }

    /// Commit an assistant message into history and flush all staged deltas to `SessionStore`.
    pub(crate) async fn commit_and_persist_assistant(
        &mut self,
        msg: AssistantMessage,
    ) -> EngineResult<()> {
        let prev_len = self.record.messages.len();
        let prev_last = self.last_committed_assistant.clone();
        self.commit_assistant_in_memory(msg);
        if let Err(err) = self.flush_delta().await {
            self.record.messages.truncate(prev_len);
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
            self.record.messages.push(Message::User {
                content: vec![UserContent::text(format!(
                    "<tool_call_truncated>Your previous output hit max_tokens and truncated tool call(s): {names_joined}. No truncated tools were executed. Please split or shorten your arguments and retry.</tool_call_truncated>"
                ))],
                timestamp: clock.now_ms(),
            });
        }

        let mut appended_steers = Vec::with_capacity(steers.len());
        for content in &steers {
            let msg = Message::User {
                content: content.clone(),
                timestamp: clock.now_ms(),
            };
            self.record.messages.push(msg.clone());
            appended_steers.push(msg);
        }

        if let Err(err) = self.flush_delta().await {
            self.record.messages.truncate(prev_len);
            self.last_committed_assistant = prev_last;
            self.failed_steers.extend(steers);
            return Err(err);
        }

        Ok((synthetic_results, appended_steers))
    }

    /// Stage ordered tool results in memory (to be flushed alongside steers or `<turn_aborted>`).
    pub(crate) fn stage_tool_results(&mut self, results: Vec<ToolResultMessage>) {
        for res in results {
            self.record.messages.push(Message::ToolResult(res));
        }
    }

    /// Append drained steers and persist all staged deltas. On persistence failure, rolls back
    /// only the steers (preserving already-staged tool results if any? Wait: rolls back to
    /// `prev_len` before steers were pushed and preserves steers in `failed_steers`).
    pub(crate) async fn apply_steers(
        &mut self,
        steers: Vec<Vec<UserContent>>,
        clock: &dyn Clock,
    ) -> EngineResult<Vec<Message>> {
        if steers.is_empty() {
            self.flush_delta().await?;
            return Ok(Vec::new());
        }
        let prev_len = self.record.messages.len();
        let mut appended = Vec::with_capacity(steers.len());
        for content in &steers {
            let msg = Message::User {
                content: content.clone(),
                timestamp: clock.now_ms(),
            };
            self.record.messages.push(msg.clone());
            appended.push(msg);
        }
        if let Err(err) = self.flush_delta().await {
            self.record.messages.truncate(prev_len);
            self.failed_steers.extend(steers);
            return Err(err);
        }
        Ok(appended)
    }

    /// Best-effort append `<turn_aborted>` marker and flush pending deltas before settling an
    /// aborted run.
    pub(crate) async fn append_turn_aborted_best_effort(
        &mut self,
        reason: &str,
        clock: &dyn Clock,
    ) {
        self.record.messages.push(Message::User {
            content: vec![UserContent::text(format!(
                "<turn_aborted reason=\"{reason}\">Previous turn was interrupted before completion. Any tool marked TOOL_OUTCOME_UNKNOWN may have partially executed; verify current state before continuing.</turn_aborted>"
            ))],
            timestamp: clock.now_ms(),
        });
        let _ = self.flush_delta().await;
    }

    /// Flush uncommitted delta `[persisted_len..]` + optional `system_prompt` update via CAS.
    pub(crate) async fn flush_delta(&mut self) -> EngineResult<()> {
        let new_msgs = self.record.messages[self.persisted_len..].to_vec();
        let set_system_prompt = if self.system_prompt_dirty {
            Some(self.effective_system_prompt.clone())
        } else {
            None
        };
        if new_msgs.is_empty() && set_system_prompt.is_none() {
            return Ok(());
        }
        let delta = SessionAppend {
            set_system_prompt,
            messages: new_msgs,
        };
        let new_version = self
            .store
            .append(&self.session_id, self.persisted_version, delta)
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
        self.coordinator.mark_session_persisted(&self.session_id);
        Ok(())
    }

    fn commit_assistant_in_memory(&mut self, msg: AssistantMessage) {
        self.last_committed_assistant = Some(msg.clone());
        self.record.messages.push(Message::Assistant(msg));
    }
}
