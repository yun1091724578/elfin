//! Facts owned by one acquired slot. Never infer persistence from a later load.
use crate::budget::BudgetGuard;
use crate::error::{EngineError, EngineResult};
use crate::session::{classify_session_call_error, run_store_op, StoreCallCtx};
use corin::core::{CallContext, CancelToken, Ctx};
use elfin_ir::{goal::*, Message, SessionAppend, SessionRecord};
use tokio::sync::oneshot;

pub(crate) fn paired(messages: &[Message]) -> bool {
    elfin_ir::validate_safe_session_prefix(messages).is_ok()
        && messages.iter().all(|m| {
            let Message::Assistant(a) = m else {
                return true;
            };
            let mut seen = std::collections::HashSet::new();
            a.content.iter().all(|b| match b {
                elfin_ir::ContentBlock::ToolCall {
                    id,
                    incomplete: false,
                    ..
                } => !id.trim().is_empty() && seen.insert(id),
                _ => true,
            })
        })
}

pub(crate) struct ControlledJournal {
    owner: Owner,
    parent: CallContext,
    ctx: Ctx,
    pub(super) snapshot: Option<SessionRecord>,
    pub(super) synthetic: bool,
    pub(super) input_staged: bool,
    evidence: oneshot::Sender<RunEvidence>,
    commit: CommitOutcome,
    input: InitialInputObservation,
    pub(super) blockers: Vec<ExecutionBlocker>,
}

impl ControlledJournal {
    pub(crate) fn new(
        owner: Owner,
        parent: CallContext,
        ctx: Ctx,
        snapshot: SessionRecord,
        synthetic: bool,
        evidence: oneshot::Sender<RunEvidence>,
    ) -> Self {
        Self {
            owner,
            parent,
            ctx,
            snapshot: Some(snapshot),
            synthetic,
            input_staged: false,
            evidence,
            commit: CommitOutcome::NotRequired,
            input: InitialInputObservation::NotSubmitted,
            blockers: Vec::new(),
        }
    }

    pub(super) async fn append(
        &mut self,
        version: u64,
        delta: SessionAppend,
        store: &StoreCallCtx,
    ) -> EngineResult<u64> {
        if self.commit == CommitOutcome::Unconfirmed {
            return Err(EngineError::protocol(
                "previous controlled write unconfirmed",
            ));
        }
        let includes_input = self.input_staged && !delta.messages.is_empty();
        if delta.messages.iter().any(|m| {
            matches!(m,Message::ToolResult(t) if t.error_kind==Some(elfin_ir::ToolErrorKind::OutcomeUnknown))
        }) && !self.blockers.contains(&ExecutionBlocker::UnknownEffect) {
            self.blockers.push(ExecutionBlocker::UnknownEffect);
        }
        let cancel = CancelToken::link_all([self.parent.cancel(), &store.cancel]);
        let mut options = self.parent.child_options().with_cancel(cancel);
        if let Some(timeout) = store.timeout {
            options = options.with_timeout(timeout);
        }
        let client = elfin_contracts::SessionControlClient::new(&self.ctx).with_options(options);
        let req = ControlledAppend {
            owner: self.owner.clone(),
            expected_version: version,
            delta,
            unknown_calls: Vec::new(),
        };
        let result = run_store_op("controlled_append", store, async move {
            client
                .controlled_append(req)
                .await
                .map_err(|e| classify_session_call_error("controlled_append", &e))
        })
        .await;
        match result {
            Ok(r) if Some(r.version) == version.checked_add(1) => {
                self.commit = CommitOutcome::Confirmed {
                    instance: self.owner.instance,
                    version: r.version,
                };
                if includes_input {
                    self.input = InitialInputObservation::Committed;
                    self.input_staged = false;
                }
                Ok(r.version)
            }
            other => {
                self.failed_write(includes_input);
                Err(other
                    .err()
                    .unwrap_or_else(|| EngineError::protocol("invalid controlled append response")))
            }
        }
    }

    pub(super) fn failed_write(&mut self, includes_input: bool) {
        self.commit = CommitOutcome::Unconfirmed;
        if includes_input {
            self.input = InitialInputObservation::Unknown;
        }
        if !self
            .blockers
            .contains(&ExecutionBlocker::RequiredWriteFailed)
        {
            self.blockers.push(ExecutionBlocker::RequiredWriteFailed);
        }
    }

    pub(super) fn freeze(mut self, budget: &BudgetGuard) {
        if budget.tokens_missing || budget.missing_metering() {
            self.blockers.push(ExecutionBlocker::MissingUsage);
        }
        let _ = self.evidence.send(RunEvidence {
            owner: self.owner,
            commit: self.commit,
            initial_input_observation: self.input,
            cost_complete: !budget.cost_incomplete,
            blockers: self.blockers,
        });
    }
}
