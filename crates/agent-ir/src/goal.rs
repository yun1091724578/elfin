//! Wire types for the restricted Session service. Only Driver interprets the
//! business payload. Session validates identity, revision, operation and ownership.
use crate::SessionAppend;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SERVICE_KEY: &str = "session_control@1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GoalKey {
    pub session_id: String,
    pub instance: u64,
    /// Canonical decimal u128, lossless through Corin's JSON object envelope.
    pub goal_id: String,
    pub revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub attempt: u64,
    pub round: u32,
    pub version: u64,
    pub reserved: ReservedLimits,
    pub known: Option<StoredFacts>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum StopIntent {
    Pause,
    Cancel,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum StoredState {
    Ready,
    Paused,
    Conflict,
    Completed,
    Cancelled,
    InFlight {
        pending: Reservation,
        stop: Option<StopIntent>,
    },
    Blocked {
        pending: Reservation,
        stop: Option<StopIntent>,
    },
    Abandoned {
        pending: Reservation,
        reason: String,
    },
}
impl StoredState {
    pub fn pending(&self) -> Option<&Reservation> {
        match self {
            Self::InFlight { pending, .. } | Self::Blocked { pending, .. } => Some(pending),
            _ => None,
        }
    }
    pub fn stop(&self) -> Option<StopIntent> {
        match self {
            Self::InFlight { stop, .. } | Self::Blocked { stop, .. } => *stop,
            _ => None,
        }
    }
    pub fn protected(&self) -> bool {
        self.pending().is_some() || matches!(self, Self::Abandoned { .. })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GoalRecord {
    pub key: GoalKey,
    pub definition: Value,
    pub expected_version: u64,
    pub state: StoredState,
    pub initial_input_committed: bool,
    pub rounds: u32,
    pub consumed: Value,
    pub cost_complete: bool,
    pub last: Option<SettlementRecord>,
    pub failure: Option<Value>,
    pub no_progress: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoalView {
    pub instance: u64,
    pub version: u64,
    pub goal: Option<GoalRecord>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Change {
    Create,
    Replace,
    Start,
    Begin,
    Stop(StopIntent),
    Block { attempt: u64 },
    Settle { attempt: u64 },
    Conflict { attempt: u64, observed_version: u64 },
    Reconcile { attempt: u64 },
    Abandon { attempt: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCas {
    pub expected: Option<GoalKey>,
    pub change: Change,
    pub next: GoalRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub goal_id: String,
    pub session_id: String,
    pub instance: u64,
    pub attempt: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledRead {
    pub goal_id: Option<String>,
    pub session_id: String,
    pub instance: u64,
    pub version: u64,
    /// None is read-only diagnosis. Some requires an admitted attempt.
    pub attempt: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledAppend {
    pub owner: Owner,
    pub expected_version: u64,
    pub delta: SessionAppend,
    pub unknown_calls: Vec<String>,
}

pub use crate::engine::{Effect, EffectId, ExecutionOrigin};
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmEffect {
    pub target: ControlledRead,
    pub id: EffectId,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TailProof {
    /// A complete, strictly valid append only needs its final line delimiter.
    pub append_newline: bool,
    pub owner: Owner,
    pub key: GoalKey,
    pub version: u64,
    pub prefix_bytes: u64,
    pub discarded_bytes: u64,
    pub digest: [u8; 32],
}

/// The storage condition must travel with the receipt, even across RPC.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CommitOutcome {
    Confirmed { instance: u64, version: u64 },
    NotRequired,
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettlementRecord {
    pub attempt: u64,
    pub version: u64,
    pub begin_version: u64,
    pub rounds_after: u32,
    pub settled_revision: u64,
    pub input_committed: bool,
    pub phase: String,
    pub reason: Value,
    pub stop: Option<StopIntent>,
    pub receipt: StoredReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum StoredReceipt {
    Automatic {
        attempt: u64,
        observed_version: u64,
        commit: CommitOutcome,
        run: String,
        facts: StoredFacts,
        halt: Value,
        check: Value,
        next_caps: Value,
    },
    Manual {
        attempt: u64,
        version: u64,
        quiescent: bool,
        history_and_effects_verified: bool,
        executed: bool,
        facts: StoredFacts,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredUsage {
    pub turns: u32,
    pub tools: u32,
    pub active_ms: u64,
    pub cost_microusd: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredFacts {
    pub input: InitialInputObservation,
    pub cost_complete: bool,
    pub usage: StoredUsage,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum InitialInputObservation {
    NotSubmitted,
    Committed,
    Unknown,
}

/// An explicit pre-dispatch decision. An RPC error is never such a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionRefusal {
    CancelledBeforeStart,
    GoalChanged,
    InstanceChanged,
    StaleAttempt,
    VersionConflict,
    HistoryInvalid,
    EffectsUnverified,
    InputMismatch,
    BudgetUnavailable,
    SessionBusy,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Admission {
    Accepted {
        snapshot: Box<crate::SessionRecord>,
        initial_input_committed: bool,
        /// Exact text binding for the first dispatch only. No Goal definition crosses this boundary.
        initial_input_sha256: Option<String>,
        reserved: Option<ReservedLimits>,
        effects_verified: bool,
    },
    Refused(AdmissionRefusal),
}

pub const ENGINE_CONTROL_KEY: &str = "engine_control@1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledRun {
    pub owner: Owner,
    pub version: u64,
    pub request: crate::RunRequest,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum HistoryCheck {
    Refused(AdmissionRefusal),
    Checked {
        instance: u64,
        version: u64,
        paired: bool,
        effects_verified: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionBlocker {
    UnknownEffect,
    RequiredWriteFailed,
    MissingUsage,
    GuardExhausted,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RunEvidence {
    pub owner: Owner,
    pub commit: CommitOutcome,
    pub initial_input_observation: InitialInputObservation,
    pub cost_complete: bool,
    pub blockers: Vec<ExecutionBlocker>,
}

/// Refused is a definitive pre-dispatch outcome. Only a real terminal carries evidence.
#[derive(Debug, Serialize, Deserialize)]
pub enum ControlledEvent {
    Refused {
        owner: Owner,
        reason: AdmissionRefusal,
    },
    Event(Box<crate::AgentEventEnvelope>),
    Terminal {
        event: Box<crate::AgentEventEnvelope>,
        evidence: RunEvidence,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReservedLimits {
    pub turns: Option<u32>,
    pub tools: Option<u32>,
    pub active_ms: Option<u64>,
    pub cost_microusd: Option<u64>,
}

impl StoredFacts {
    /// A later observation cannot erase an established lower bound. Only
    /// explicit reconciliation may close a gap in cost metering.
    pub fn covers(&self, prior: &Self, reconcile: bool) -> bool {
        (prior.input != InitialInputObservation::Committed || self.input == prior.input)
            && (reconcile || prior.cost_complete || !self.cost_complete)
            && self.usage.turns >= prior.usage.turns
            && self.usage.tools >= prior.usage.tools
            && self.usage.active_ms >= prior.usage.active_ms
            && self.usage.cost_microusd >= prior.usage.cost_microusd
    }
}
