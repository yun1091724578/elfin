use super::{
    budget::{Caps, Usage},
    error::Error,
};

/// Coarse lifecycle projection derived from [`GoalState`].
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Paused,
    /// Session version conflict observed on settlement (no in-flight attempt; may `start` or `Cancel`).
    Conflict,
    /// Uncertain in-flight attempt held on disk (must `reconcile` or `abandon`; never `start`).
    Blocked,
    Completed,
    Cancelled,
    Abandoned,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Pause,
    Cancel,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub session_id: String,
    pub instance: u64,
    #[serde(with = "super::identity")]
    pub goal_id: u128,
    pub revision: u64,
}

use super::definition::validate_definition;
pub use super::definition::Definition;

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    /// Begin revision within this goal. Never derived from the consumed Round count.
    pub attempt: u64,
    pub round: u32,
    pub version: u64,
    pub reserved: Caps,
    pub known: Option<Facts>,
}

/// Authoritative sum-type state machine making illegal `(phase, pending, stop, abandoned)`
/// combinations unrepresentable in the type system.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum GoalState {
    Ready,
    Paused,
    /// Settlement observed a concurrent session version advance (`observed_version > version`).
    /// Carries no in-flight attempt; caller may `start(confirmed_version)` or `control(Cancel)`.
    Conflict,
    /// Attempt reserved and executing (`pending` is guaranteed present; optional `stop` latched).
    InFlight {
        pending: Pending,
        stop: Option<Stop>,
    },
    /// Uncertain attempt awaiting manual `reconcile()` or `abandon()` (`pending` is guaranteed
    /// present; `start()` is structurally unreachable).
    Blocked {
        pending: Pending,
        stop: Option<Stop>,
    },
    Completed,
    Cancelled,
    Abandoned {
        pending: Pending,
        reason: String,
    },
}

impl GoalState {
    pub fn phase(&self) -> Phase {
        match self {
            Self::Ready | Self::InFlight { .. } => Phase::Ready,
            Self::Paused => Phase::Paused,
            Self::Conflict => Phase::Conflict,
            Self::Blocked { .. } => Phase::Blocked,
            Self::Completed => Phase::Completed,
            Self::Cancelled => Phase::Cancelled,
            Self::Abandoned { .. } => Phase::Abandoned,
        }
    }

    pub fn pending(&self) -> Option<Pending> {
        match self {
            Self::InFlight { pending, .. } | Self::Blocked { pending, .. } => Some(*pending),
            _ => None,
        }
    }

    pub fn stop(&self) -> Option<Stop> {
        match self {
            Self::InFlight { stop, .. } | Self::Blocked { stop, .. } => *stop,
            _ => None,
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Cancelled | Self::Abandoned { .. }
        )
    }
}

/// Validated, serializable representation of a [`Goal`] for persistence round-trips.
///
/// Rehydration MUST go through [`Goal::from_snapshot`], which enforces every domain invariant
/// fail-closed before constructing a live [`Goal`].
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct GoalSnapshot {
    pub key: Key,
    pub definition: Definition,
    pub expected_version: u64,
    pub state: GoalState,
    pub initial_input_committed: bool,
    pub rounds: u32,
    pub consumed: Usage,
    pub cost_complete: bool,
    pub last: Option<Settlement>,
    pub failure: Option<Failure>,
    pub no_progress: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goal {
    key: Key,
    definition: Definition,
    expected_version: u64,
    state: GoalState,
    initial_input_committed: bool,
    rounds: u32,
    consumed: Usage,
    cost_complete: bool,
    last: Option<Settlement>,
    failure: Option<Failure>,
    no_progress: u32,
}

/// Compare both caller-selected and currently registered identities. A remount
/// must allocate a fresh id. Only the host can establish this current value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Control {
    pub selected: Option<u128>,
    pub active: Option<u128>,
    pub action: Stop,
}

fn validate_pending_snapshot(
    pending: &Pending,
    key: &Key,
    snap: &GoalSnapshot,
    expected_version: Option<u64>,
) -> Result<(), Error> {
    if pending.attempt < 2
        || pending.attempt > key.revision
        || snap.rounds >= snap.definition.limits.rounds
        || snap.rounds.checked_add(1) != Some(pending.round)
        || pending
            .reserved
            .intersect(snap.definition.limits.remaining(snap.consumed))
            != pending.reserved
        || (pending.reserved.cost_microusd.is_some() && !snap.cost_complete)
        || snap
            .last
            .as_ref()
            .is_some_and(|s| s.settled_revision >= pending.attempt)
        || !pending.reserved.available()
    {
        return Err(Error::Invalid);
    }
    if let Some(exp) = expected_version {
        if pending.version != exp {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

impl Goal {
    /// Session checks absence and supplies a fresh goal id and real instance.
    pub fn create(
        session_id: String,
        instance: u64,
        goal_id: u128,
        version: u64,
        definition: Definition,
    ) -> Result<Self, Error> {
        if goal_id == 0 || session_id.trim().is_empty() {
            return Err(Error::Invalid);
        }
        validate_definition(&definition)?;
        Ok(Self {
            key: Key {
                session_id,
                instance,
                goal_id,
                revision: 1,
            },
            definition,
            expected_version: version,
            state: GoalState::Ready,
            initial_input_committed: false,
            rounds: 0,
            consumed: Usage::default(),
            cost_complete: true,
            last: None,
            failure: None,
            no_progress: 0,
        })
    }

    /// Reconstruct a [`Goal`] from a persisted [`GoalSnapshot`], rejecting any corrupt or
    /// invariant-violating state fail-closed.
    pub fn from_snapshot(snap: GoalSnapshot) -> Result<Self, Error> {
        if snap.key.goal_id == 0 || snap.key.revision == 0 || snap.key.session_id.trim().is_empty()
        {
            return Err(Error::Invalid);
        }
        validate_definition(&snap.definition)?;
        if snap.rounds > snap.definition.limits.rounds {
            return Err(Error::Invalid);
        }
        if (snap.no_progress > 0) != snap.failure.is_some() {
            return Err(Error::Invalid);
        }
        validate_recovery(&snap)?;
        match &snap.state {
            GoalState::InFlight { pending, .. } | GoalState::Blocked { pending, .. } => {
                validate_pending_snapshot(pending, &snap.key, &snap, Some(snap.expected_version))?;
            }
            GoalState::Abandoned { pending, reason } => {
                if reason.trim().is_empty() || reason.len() > 1024 {
                    return Err(Error::Invalid);
                }
                validate_pending_snapshot(pending, &snap.key, &snap, None)?;
                if snap.expected_version < pending.version {
                    return Err(Error::Invalid);
                }
            }
            GoalState::Ready
            | GoalState::Paused
            | GoalState::Conflict
            | GoalState::Completed
            | GoalState::Cancelled => {}
        }
        Ok(Self {
            key: snap.key,
            definition: snap.definition,
            expected_version: snap.expected_version,
            state: snap.state,
            initial_input_committed: snap.initial_input_committed,
            rounds: snap.rounds,
            consumed: snap.consumed,
            cost_complete: snap.cost_complete,
            last: snap.last,
            failure: snap.failure,
            no_progress: snap.no_progress,
        })
    }

    pub fn snapshot(&self) -> GoalSnapshot {
        GoalSnapshot {
            key: self.key.clone(),
            definition: self.definition.clone(),
            expected_version: self.expected_version,
            state: self.state.clone(),
            initial_input_committed: self.initial_input_committed,
            rounds: self.rounds,
            consumed: self.consumed,
            cost_complete: self.cost_complete,
            last: self.last.clone(),
            failure: self.failure.clone(),
            no_progress: self.no_progress,
        }
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    pub fn definition(&self) -> &Definition {
        &self.definition
    }

    pub fn expected_version(&self) -> u64 {
        self.expected_version
    }

    pub fn state(&self) -> &GoalState {
        &self.state
    }

    pub fn phase(&self) -> Phase {
        self.state.phase()
    }

    pub fn initial_input_committed(&self) -> bool {
        self.initial_input_committed
    }

    pub fn rounds(&self) -> u32 {
        self.rounds
    }

    pub fn consumed(&self) -> Usage {
        self.consumed
    }

    pub fn cost_complete(&self) -> bool {
        self.cost_complete
    }

    pub fn pending(&self) -> Option<Pending> {
        self.state.pending()
    }

    pub fn stop(&self) -> Option<Stop> {
        self.state.stop()
    }

    pub fn last(&self) -> Option<&Settlement> {
        self.last.as_ref()
    }

    pub fn failure(&self) -> Option<&Failure> {
        self.failure.as_ref()
    }

    pub fn no_progress(&self) -> u32 {
        self.no_progress
    }

    pub fn abandoned(&self) -> Option<(Pending, &str)> {
        match &self.state {
            GoalState::Abandoned { pending, reason } => Some((*pending, reason.as_str())),
            _ => None,
        }
    }

    fn next(&self, key: &Key) -> Result<Self, Error> {
        if key != &self.key {
            return Err(Error::Conflict);
        }
        let mut next = self.clone();
        next.key.revision = key.revision.checked_add(1).ok_or(Error::Overflow)?;
        Ok(next)
    }

    pub fn replace(
        &self,
        key: &Key,
        version: u64,
        new_id: u128,
        definition: Definition,
        quiescent: bool,
    ) -> Result<Self, Error> {
        let revision = self.next(key)?.key.revision;
        if !quiescent
            || version < self.version_floor()
            || new_id == key.goal_id
            || !matches!(self.state, GoalState::Completed | GoalState::Cancelled)
        {
            return Err(Error::Illegal);
        }
        let mut fresh = Self::create(
            key.session_id.clone(),
            key.instance,
            new_id,
            version,
            definition,
        )?;
        fresh.key.revision = revision;
        Ok(fresh)
    }

    fn remaining(&self, caps: Caps) -> Result<Caps, Error> {
        let limits = self.definition.limits;
        let available = limits.remaining(self.consumed).intersect(caps);
        if self.rounds >= limits.rounds
            || self.no_progress >= limits.no_progress
            || !available.available()
            || (available.cost_microusd.is_some() && !self.cost_complete)
        {
            return Err(Error::Exhausted);
        }
        Ok(available)
    }

    fn version_floor(&self) -> u64 {
        self.last.as_ref().map_or(self.expected_version, |s| {
            self.expected_version.max(s.version)
        })
    }

    /// Caller revalidates authorization, history and binding before explicit start.
    pub fn start(&self, key: &Key, confirmed_version: u64, caps: Caps) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        if !matches!(
            self.state,
            GoalState::Ready | GoalState::Paused | GoalState::Conflict
        ) {
            return Err(Error::Illegal);
        }
        self.remaining(caps)?;
        next.state = GoalState::Ready;
        if confirmed_version < self.version_floor() {
            return Err(Error::Conflict);
        }
        next.expected_version = confirmed_version;
        Ok(next)
    }

    pub fn begin(&self, key: &Key, version: u64, caps: Caps) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        if version != self.expected_version {
            return Err(Error::Conflict);
        }
        if !matches!(self.state, GoalState::Ready) {
            return Err(Error::Illegal);
        }
        let reserved = self.remaining(caps)?;
        next.state = GoalState::InFlight {
            pending: Pending {
                attempt: next.key.revision,
                round: self.rounds + 1,
                version,
                reserved,
                known: None,
            },
            stop: None,
        };
        Ok(next)
    }

    pub fn control(&self, key: &Key, cmd: Control) -> Result<Self, Error> {
        if cmd.selected != cmd.active || key != &self.key {
            return Err(Error::Conflict);
        }
        if self.state.is_terminal()
            || self.stop() == Some(Stop::Cancel)
            || self.stop() == Some(cmd.action)
            || (cmd.action == Stop::Pause && matches!(self.state, GoalState::Paused))
        {
            return Ok(self.clone());
        }
        let mut next = self.next(key)?;
        next.state = match &self.state {
            GoalState::InFlight { pending, .. } => GoalState::InFlight {
                pending: *pending,
                stop: Some(cmd.action),
            },
            GoalState::Blocked { pending, .. } => GoalState::Blocked {
                pending: *pending,
                stop: Some(cmd.action),
            },
            GoalState::Ready => match cmd.action {
                Stop::Cancel => GoalState::Cancelled,
                Stop::Pause => GoalState::Paused,
            },
            GoalState::Paused | GoalState::Conflict => match cmd.action {
                Stop::Cancel => GoalState::Cancelled,
                Stop::Pause => return Err(Error::Illegal),
            },
            GoalState::Completed | GoalState::Cancelled | GoalState::Abandoned { .. } => {
                unreachable!("terminal states return early above")
            }
        };
        Ok(next)
    }

    fn pending_attempt(&self, id: u64) -> Result<(Pending, Option<Stop>), Error> {
        match self.state {
            GoalState::InFlight { pending, stop } | GoalState::Blocked { pending, stop }
                if pending.attempt == id =>
            {
                Ok((pending, stop))
            }
            _ => Err(Error::Conflict),
        }
    }

    /// Uncertain execution, including restart with an orphaned reservation.
    pub fn block(&self, key: &Key, id: u64, facts: Option<Facts>) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        let (mut pending, stop) = self.pending_attempt(id)?;
        if let Some(mut f) = facts {
            if let Some(old) = pending.known {
                // A later subtotal is not evidence that a previous gap closed.
                f.cost_complete &= old.cost_complete;
                if !f.usage.covers(old.usage)
                    || (old.input == Input::Committed && f.input != Input::Committed)
                {
                    return Err(Error::Conflict);
                }
            }
            pending.known = Some(f);
        }
        next.state = GoalState::Blocked { pending, stop };
        Ok(next)
    }

    /// Host has excluded dispatch and stopped all writers. The Session CAS must
    /// still compare the manually inspected Journal version.
    pub fn abandon(
        &self,
        key: &Key,
        id: u64,
        version: u64,
        quiescent: bool,
        reason: String,
    ) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        let (pending, _) = self.pending_attempt(id)?;
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(Error::Invalid);
        }
        if version < pending.version
            || !quiescent
            || !matches!(self.state, GoalState::Blocked { .. })
        {
            return Err(Error::Illegal);
        }
        next.expected_version = version;
        next.state = GoalState::Abandoned { pending, reason };
        Ok(next)
    }
}

pub use super::observation::*;

pub use super::failure::Failure;

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Before { budget_available: bool },
    Satisfied,
    Incomplete { failure: Failure, has_next: bool },
    Unknown,
    Stale,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    SlowConsumer,
    UnconsumedInput,
    Permission,
    Workspace,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub attempt: u64,
    pub observed_version: u64,
    pub run: Run,
    pub commit: Commit,
    /// A missing or invalid required field must never become a default value.
    pub facts: Option<Facts>,
    pub halt: Option<Halt>,
    pub check: Check,
    pub next_caps: Caps,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Conflict,
    Stop(Stop),
    Halt(Halt),
    NoCommit,
    Run(Run),
    Satisfied,
    Limit,
    NoProgress,
    NoStep,
    UnverifiedCheck,
    Continue,
    Reconciled,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub attempt: u64,
    pub version: u64,
    pub phase: Phase,
    pub stop: Option<Stop>,
    pub reason: Reason,
    begin_version: u64,
    rounds_after: u32,
    settled_revision: u64,
    /// Includes earlier rounds, even when the latest receipt is synthetic.
    input_committed: bool,
    /// Exact bounded payload for lost replies. No provider text or events.
    receipt: Receipt,
}

impl Settlement {
    pub fn settled_revision(&self) -> u64 {
        self.settled_revision
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
enum Receipt {
    Automatic(Report),
    Manual(Verification),
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verification {
    pub attempt: u64,
    pub version: u64,
    pub quiescent: bool,
    pub history_and_effects_verified: bool,
    pub executed: bool,
    pub facts: Facts,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Hold,
    Check,
    Settle(Phase, Reason),
}

/// Internal SSOT evaluation outcome carrying the exact attributable `known` bound on `Hold`, so
/// `decide()` and `settle()` never duplicate receipt contradiction logic.
enum EvalDecision {
    Hold { known: Option<Facts> },
    Check,
    Settle(GoalState, Reason),
}

impl EvalDecision {
    fn to_public(&self) -> Decision {
        match self {
            Self::Hold { .. } => Decision::Hold,
            Self::Check => Decision::Check,
            Self::Settle(state, reason) => Decision::Settle(state.phase(), *reason),
        }
    }
}

fn valid_nonexecution(f: Facts) -> bool {
    f.input == Input::NotSubmitted
        && f.cost_complete
        && f.usage.turns == 0
        && f.usage.tools == 0
        && f.usage.cost_microusd == 0
}

impl Goal {
    fn account(&mut self, p: Pending, executed: bool, f: Facts) -> Result<(), Error> {
        if f.input == Input::Unknown
            || (!executed && !valid_nonexecution(f))
            || (!f.cost_complete && p.reserved.cost_microusd.is_some())
            || p.known.is_some_and(|known| {
                !f.usage.covers(known.usage)
                    || (known.input == Input::Committed && f.input != Input::Committed)
            })
        {
            return Err(Error::Unverified);
        }
        self.initial_input_committed |= f.input == Input::Committed;
        if executed {
            self.rounds = p.round;
        }
        self.consumed = self.consumed.add(f.usage)?;
        self.cost_complete &= f.cost_complete;
        Ok(())
    }

    /// Project from the committed snapshot every time, even after a control CAS race.
    /// Single Source of Truth for both `decide()` and `settle()`, including exact attributable
    /// lower-bound sanitization when holding an uncertain or contradictory receipt.
    fn evaluate(&self, r: &Report) -> Result<(Self, EvalDecision), Error> {
        use EvalDecision::{Check as EvalCheck, Hold, Settle};

        let (p, stop) = match self.state {
            GoalState::InFlight { pending, stop } if pending.attempt == r.attempt => {
                (pending, stop)
            }
            GoalState::Blocked { pending, .. } if pending.attempt == r.attempt => {
                return Err(Error::Illegal);
            }
            _ => return Err(Error::Conflict),
        };

        let mut next = self.clone();
        let Some(f) = r.facts else {
            return Ok((next, Hold { known: None }));
        };

        // Contradictory non-execution receipts must never establish a lower bound in `pending.known`.
        let non_exec_contradiction = r.run == Run::NotExecuted
            && (r.commit != Commit::NotRequired || !valid_nonexecution(f));

        let version = match r.commit {
            Commit::Confirmed { instance, version }
                if instance == self.key.instance
                    && version > p.version
                    && r.run != Run::NotExecuted =>
            {
                if r.observed_version < version {
                    return Ok((next, Hold { known: None }));
                }
                version
            }
            Commit::Confirmed { .. } => {
                // Foreign instance, non-advancing version, or NotExecuted with Confirmed commit.
                return Ok((next, Hold { known: None }));
            }
            Commit::NotRequired if r.observed_version < p.version || non_exec_contradiction => {
                return Ok((next, Hold { known: None }));
            }
            Commit::NotRequired if f.input == Input::Committed => {
                return Ok((
                    next,
                    Hold {
                        known: Some(Facts {
                            input: Input::Unknown,
                            ..f
                        }),
                    },
                ));
            }
            Commit::NotRequired => p.version,
            Commit::Unconfirmed => {
                let known = (!non_exec_contradiction).then_some(f);
                return Ok((next, Hold { known }));
            }
        };

        if r.run == Run::Uncertain {
            return Ok((next, Hold { known: Some(f) }));
        }

        match next.account(p, r.run != Run::NotExecuted, f) {
            Ok(()) => {}
            Err(Error::Overflow) => return Err(Error::Overflow),
            Err(_) => return Ok((next, Hold { known: Some(f) })),
        }

        let limits = self.definition.limits;
        let over = f.usage.active_ms > p.reserved.active_ms.unwrap_or(u64::MAX)
            || p.reserved.turns.is_some_and(|v| f.usage.turns > v)
            || p.reserved.tools.is_some_and(|v| f.usage.tools > v)
            || p.reserved
                .cost_microusd
                .is_some_and(|v| f.usage.cost_microusd > v);
        // A Pause racing a completed check must not erase an observed failure, but an
        // invalidated environment (`Halt::Permission | Halt::Workspace`) or budget overrun must
        // never pollute `no_progress` or `failure`.
        if let Check::Incomplete { failure, .. } = &r.check {
            if r.observed_version == version
                && r.run == Run::Completed
                && r.commit != Commit::NotRequired
                && next.initial_input_committed
                && !matches!(r.halt, Some(Halt::Permission | Halt::Workspace))
                && !over
            {
                next.no_progress = if self.failure.as_ref() == Some(failure) {
                    self.no_progress.saturating_add(1)
                } else {
                    1
                };
                next.failure = Some(failure.clone());
            }
        }

        let decision = if r.observed_version > version {
            Settle(
                if stop == Some(Stop::Cancel) {
                    GoalState::Cancelled
                } else {
                    GoalState::Conflict
                },
                Reason::Conflict,
            )
        } else if let Some(s) = stop {
            Settle(
                if s == Stop::Cancel {
                    GoalState::Cancelled
                } else {
                    GoalState::Paused
                },
                Reason::Stop(s),
            )
        } else if let Some(halt) = r.halt {
            Settle(GoalState::Paused, Reason::Halt(halt))
        } else if r.run != Run::Completed {
            Settle(GoalState::Paused, Reason::Run(r.run))
        } else if r.commit == Commit::NotRequired || !next.initial_input_committed {
            Settle(GoalState::Paused, Reason::NoCommit)
        } else if over {
            Settle(GoalState::Paused, Reason::Limit)
        } else {
            match &r.check {
                Check::Before { budget_available } => {
                    let active_cap = p.reserved.active_ms.unwrap_or(u64::MAX);
                    if *budget_available
                        && next.consumed.active_ms < limits.active_ms
                        && f.usage.active_ms < active_cap
                    {
                        EvalCheck
                    } else {
                        Settle(GoalState::Paused, Reason::Limit)
                    }
                }
                Check::Satisfied => Settle(GoalState::Completed, Reason::Satisfied),
                Check::Incomplete { has_next, .. } => {
                    if next.no_progress >= limits.no_progress {
                        Settle(GoalState::Paused, Reason::NoProgress)
                    } else if next.remaining(r.next_caps).is_err() {
                        Settle(GoalState::Paused, Reason::Limit)
                    } else if !has_next {
                        Settle(GoalState::Paused, Reason::NoStep)
                    } else {
                        Settle(GoalState::Ready, Reason::Continue)
                    }
                }
                Check::Unknown | Check::Stale => Settle(GoalState::Paused, Reason::UnverifiedCheck),
            }
        };
        Ok((next, decision))
    }

    /// This is a projection only. No check or Run may start on a stale snapshot.
    pub fn decide(&self, report: &Report) -> Result<Decision, Error> {
        Ok(self.evaluate(report)?.1.to_public())
    }

    fn finish(
        &mut self,
        attempt: u64,
        version: u64,
        next_state: GoalState,
        reason: Reason,
        receipt: Receipt,
    ) {
        let stop = self.stop();
        let begin_version = self.expected_version;
        if reason != Reason::Conflict {
            self.expected_version = version;
        }
        let phase = next_state.phase();
        self.state = next_state;
        self.last = Some(Settlement {
            attempt,
            version,
            phase,
            stop,
            reason,
            begin_version,
            rounds_after: self.rounds,
            settled_revision: self.key.revision,
            input_committed: self.initial_input_committed,
            receipt,
        });
    }

    fn same_goal_identity(&self, original: &Key) -> bool {
        original.session_id == self.key.session_id
            && original.instance == self.key.instance
            && original.goal_id == self.key.goal_id
    }

    /// Check whether `key` is an authorized lost-reply retry key for the most recent settlement.
    /// `allow_current_key` is `true` for idempotent `settle()` retries and `false` for `reconcile()`
    /// (which requires the pre-reconcile `Blocked` key so direct calls on a `Paused` key fail).
    fn matches_replay_key(&self, key: &Key, s: &Settlement, allow_current_key: bool) -> bool {
        s.settled_revision == self.key.revision
            && (key.revision.checked_add(1) == Some(self.key.revision)
                || (allow_current_key && key.revision == self.key.revision))
    }

    /// Read-only lost-reply check for `settle()`. Never grants another dispatch.
    pub fn confirmed(&self, original: &Key, report: &Report) -> Option<&Settlement> {
        if !self.same_goal_identity(original) {
            return None;
        }
        self.last.as_ref().filter(|s| {
            s.attempt == report.attempt
                && matches!(&s.receipt, Receipt::Automatic(old) if old == report)
        })
    }

    /// Read-only lost-reply check for `reconcile()`. Never grants another dispatch.
    pub fn confirmed_reconcile(
        &self,
        original: &Key,
        verification: &Verification,
    ) -> Option<&Settlement> {
        if !self.same_goal_identity(original) {
            return None;
        }
        self.last.as_ref().filter(|s| {
            s.attempt == verification.attempt
                && matches!(&s.receipt, Receipt::Manual(old) if old == verification)
        })
    }

    pub fn settle(&self, key: &Key, r: Report) -> Result<Self, Error> {
        if self.pending().is_none()
            && self
                .confirmed(key, &r)
                .is_some_and(|s| self.matches_replay_key(key, s, true))
        {
            return Ok(self.clone());
        }
        let revision = self.next(key)?.key.revision;
        let (mut next, action) = self.evaluate(&r)?;
        match action {
            EvalDecision::Check => Err(Error::Illegal),
            EvalDecision::Hold { known } => self.block(key, r.attempt, known),
            EvalDecision::Settle(next_state, reason) => {
                next.key.revision = revision;
                next.finish(
                    r.attempt,
                    r.observed_version,
                    next_state,
                    reason,
                    Receipt::Automatic(r),
                );
                Ok(next)
            }
        }
    }

    pub fn reconcile(&self, key: &Key, v: Verification) -> Result<Self, Error> {
        if self.pending().is_none()
            && self
                .confirmed_reconcile(key, &v)
                .is_some_and(|s| self.matches_replay_key(key, s, false))
        {
            return Ok(self.clone());
        }
        let mut next = self.next(key)?;
        let (p, stop) = match self.state {
            GoalState::Blocked { pending, stop } if pending.attempt == v.attempt => (pending, stop),
            GoalState::InFlight { pending, .. } if pending.attempt == v.attempt => {
                return Err(Error::Unverified);
            }
            _ => return Err(Error::Conflict),
        };
        if !v.quiescent
            || !v.history_and_effects_verified
            || v.version < p.version
            || (v.facts.input == Input::Committed && v.version == p.version)
        {
            return Err(Error::Unverified);
        }
        next.account(p, v.executed, v.facts)?;
        let next_state = if stop == Some(Stop::Cancel) {
            GoalState::Cancelled
        } else {
            GoalState::Paused
        };
        next.finish(
            v.attempt,
            v.version,
            next_state,
            Reason::Reconciled,
            Receipt::Manual(v),
        );
        Ok(next)
    }
}

fn validate_recovery(snap: &GoalSnapshot) -> Result<(), Error> {
    if let Some(ref s) = snap.last {
        let (attempt, version, facts) = match &s.receipt {
            Receipt::Automatic(r) => (
                r.attempt,
                r.observed_version,
                r.facts.ok_or(Error::Invalid)?,
            ),
            Receipt::Manual(v) => (v.attempt, v.version, v.facts),
        };
        let same_revision = s.settled_revision == snap.key.revision;
        let executed = match &s.receipt {
            Receipt::Manual(v) => {
                if !v.quiescent
                    || !v.history_and_effects_verified
                    || v.version < s.begin_version
                    || (facts.input == Input::Committed && v.version == s.begin_version)
                    || s.phase
                        != if s.stop == Some(Stop::Cancel) {
                            Phase::Cancelled
                        } else {
                            Phase::Paused
                        }
                    || s.reason != Reason::Reconciled
                {
                    return Err(Error::Invalid);
                }
                v.executed
            }
            Receipt::Automatic(r) => {
                if matches!(s.phase, Phase::Completed | Phase::Ready)
                    && (r.run != Run::Completed
                        || !s.input_committed
                        || r.halt.is_some()
                        || s.stop.is_some()
                        || !matches!(r.commit, Commit::Confirmed { .. })
                        || !matches!(
                            (&s.phase, &s.reason, &r.check),
                            (Phase::Completed, Reason::Satisfied, Check::Satisfied)
                                | (
                                    Phase::Ready,
                                    Reason::Continue,
                                    Check::Incomplete { has_next: true, .. }
                                )
                        ))
                {
                    return Err(Error::Invalid);
                }
                let submitted = match r.commit {
                    Commit::Confirmed { instance, version }
                        if instance == snap.key.instance
                            && version > s.begin_version
                            && r.run != Run::NotExecuted =>
                    {
                        version
                    }
                    Commit::NotRequired if facts.input != Input::Committed => s.begin_version,
                    _ => return Err(Error::Invalid),
                };
                if r.run == Run::Uncertain
                    || submitted > version
                    || (submitted < version) != (s.reason == Reason::Conflict)
                {
                    return Err(Error::Invalid);
                }
                r.run != Run::NotExecuted
            }
        };
        if s.rounds_after != snap.rounds
            || (executed && snap.rounds == 0)
            || (!executed && !valid_nonexecution(facts))
            || facts.input == Input::Unknown
            || (same_revision
                && snap.expected_version
                    != if s.reason == Reason::Conflict {
                        s.begin_version
                    } else {
                        s.version
                    })
            || s.attempt != attempt
            || s.version != version
            || s.attempt >= s.settled_revision
            || !snap.consumed.covers(facts.usage)
            || s.input_committed != snap.initial_input_committed
            || (facts.input == Input::Committed && !snap.initial_input_committed)
            || (snap.cost_complete && !facts.cost_complete)
            || (same_revision && (s.phase != snap.state.phase() || snap.state.pending().is_some()))
            || (matches!(s.phase, Phase::Completed | Phase::Cancelled) && !same_revision)
            || s.settled_revision == 0
            || s.settled_revision > snap.key.revision
            || s.attempt < 2
            || s.attempt > snap.key.revision
        {
            return Err(Error::Invalid);
        }
    }
    if matches!(snap.state, GoalState::Completed)
        && !snap
            .last
            .as_ref()
            .is_some_and(|s| s.phase == Phase::Completed)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
