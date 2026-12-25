use super::{
    budget::{Caps, Limits, Usage},
    error::Error,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Paused,
    Blocked,
    Completed,
    Cancelled,
    Abandoned,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Pause,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub session_id: String,
    pub instance: u64,
    pub goal_id: u128,
    pub revision: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub objective: String,
    pub checker: String,
    pub scope: String,
    pub limits: Limits,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    /// Begin revision within this goal. Never derived from the consumed Round count.
    pub attempt: u64,
    pub round: u32,
    pub version: u64,
    pub reserved: Caps,
    pub known: Option<Facts>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goal {
    pub key: Key,
    pub definition: Definition,
    pub expected_version: u64,
    pub phase: Phase,
    pub initial_input_committed: bool,
    pub rounds: u32,
    pub consumed: Usage,
    pub cost_complete: bool,
    pub pending: Option<Pending>,
    pub stop: Option<Stop>,
    pub last: Option<Settlement>,
    pub failure: Option<Failure>,
    pub no_progress: u32,
    pub abandoned: Option<(Pending, String)>,
}

/// Compare both caller-selected and currently registered identities. A remount
/// must allocate a fresh id. Only the host can establish this current value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Control {
    pub selected: Option<u128>,
    pub active: Option<u128>,
    pub action: Stop,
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
        let limits = definition.limits;
        if goal_id == 0
            || session_id.trim().is_empty()
            || definition.objective.trim().is_empty()
            || definition.objective.len() > 16384
            || [&definition.checker, &definition.scope]
                .iter()
                .any(|s| s.trim().is_empty() || s.len() > 1024)
            || limits.rounds == 0
            || limits.no_progress == 0
            || !limits.remaining(Usage::default()).available()
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            key: Key {
                session_id,
                instance,
                goal_id,
                revision: 1,
            },
            definition,
            expected_version: version,
            phase: Phase::Ready,
            initial_input_committed: false,
            rounds: 0,
            consumed: Usage::default(),
            cost_complete: true,
            pending: None,
            stop: None,
            last: None,
            failure: None,
            no_progress: 0,
            abandoned: None,
        })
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
            || new_id == key.goal_id
            || self.pending.is_some()
            || !matches!(self.phase, Phase::Completed | Phase::Cancelled)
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

    /// Caller revalidates authorization, history and binding before explicit start.
    pub fn start(&self, key: &Key, confirmed_version: u64, caps: Caps) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        if self.pending.is_some()
            || !matches!(self.phase, Phase::Ready | Phase::Paused | Phase::Blocked)
        {
            return Err(Error::Illegal);
        }
        self.remaining(caps)?;
        next.phase = Phase::Ready;
        next.stop = None;
        next.expected_version = confirmed_version;
        Ok(next)
    }

    pub fn begin(&self, key: &Key, version: u64, caps: Caps) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        if version != self.expected_version {
            return Err(Error::Conflict);
        }
        if self.phase != Phase::Ready || self.pending.is_some() || self.stop.is_some() {
            return Err(Error::Illegal);
        }
        let reserved = self.remaining(caps)?;
        next.pending = Some(Pending {
            attempt: next.key.revision,
            round: self.rounds + 1,
            version,
            reserved,
            known: None,
        });
        Ok(next)
    }

    pub fn control(&self, key: &Key, cmd: Control) -> Result<Self, Error> {
        if cmd.selected != cmd.active || key != &self.key {
            return Err(Error::Conflict);
        }
        if matches!(
            self.phase,
            Phase::Completed | Phase::Cancelled | Phase::Abandoned
        ) || self.stop == Some(Stop::Cancel)
            || self.stop == Some(cmd.action)
            || (cmd.action == Stop::Pause && self.phase == Phase::Paused)
        {
            return Ok(self.clone());
        }
        let mut next = self.next(key)?;
        if self.pending.is_some() {
            next.stop = Some(cmd.action);
        } else {
            next.phase = match cmd.action {
                Stop::Cancel => Phase::Cancelled,
                Stop::Pause if self.phase == Phase::Ready => Phase::Paused,
                _ => return Err(Error::Illegal),
            };
        }
        Ok(next)
    }

    fn attempt(&self, id: u64) -> Result<Pending, Error> {
        self.pending
            .filter(|p| p.attempt == id)
            .ok_or(Error::Conflict)
    }

    /// Uncertain execution, including restart with an orphaned reservation.
    pub fn block(&self, key: &Key, id: u64, facts: Option<Facts>) -> Result<Self, Error> {
        let mut next = self.next(key)?;
        let mut pending = self.attempt(id)?;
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
        next.pending = Some(pending);
        next.phase = Phase::Blocked;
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
        let pending = self.attempt(id)?;
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(Error::Invalid);
        }
        if !quiescent || self.phase != Phase::Blocked {
            return Err(Error::Illegal);
        }
        next.phase = Phase::Abandoned;
        next.expected_version = version;
        next.abandoned = Some((pending, reason));
        next.pending = None;
        next.stop = None;
        Ok(next)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    NotSubmitted,
    Committed,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    Confirmed { instance: u64, version: u64 },
    NotRequired,
    Unconfirmed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub input: Input,
    pub usage: Usage,
    pub cost_complete: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    NotExecuted,
    Completed,
    BudgetExceeded,
    GuardExhausted,
    NeedsHuman,
    Failed,
    Cancelled,
    UnknownBlocker,
    /// Broken stream, writers still active, unknown effects or required usage.
    Uncertain,
}

/// Sorted stable identifiers, never raw logs or paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(Vec<(String, String)>);
impl Failure {
    pub fn new(mut cases: Vec<(String, String)>) -> Result<Self, Error> {
        if cases.is_empty()
            || cases.len() > 64
            || cases.iter().any(|(id, kind)| {
                id.trim().is_empty() || kind.trim().is_empty() || id.len() > 256 || kind.len() > 64
            })
        {
            return Err(Error::Invalid);
        }
        cases.sort_unstable();
        if cases.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Invalid);
        }
        Ok(Self(cases))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Before { budget_available: bool },
    Satisfied,
    Incomplete { failure: Failure, has_next: bool },
    Unknown,
    Stale,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    SlowConsumer,
    UnconsumedInput,
    Permission,
    Workspace,
}
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub attempt: u64,
    pub version: u64,
    pub phase: Phase,
    pub stop: Option<Stop>,
    pub reason: Reason,
    settled_revision: u64,
    /// Exact bounded payload for lost replies. No provider text or events.
    receipt: Receipt,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum Receipt {
    Automatic(Report),
    Manual(Verification),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verification {
    pub attempt: u64,
    pub version: u64,
    pub quiescent: bool,
    pub history_and_effects_verified: bool,
    pub executed: bool,
    pub facts: Facts,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Hold,
    Check,
    Settle(Phase, Reason),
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
    fn evaluate(&self, r: &Report) -> Result<(Self, Decision), Error> {
        use Decision::{Hold, Settle};
        use Phase::{Blocked, Cancelled, Completed, Paused, Ready};
        let p = self.attempt(r.attempt)?;
        if self.phase != Ready {
            return Err(Error::Illegal);
        }
        let mut next = self.clone();
        let Some(f) = r.facts else {
            return Ok((next, Hold));
        };
        let version = match r.commit {
            Commit::Confirmed { instance, version }
                if instance == self.key.instance
                    && version > p.version
                    && r.run != Run::NotExecuted =>
            {
                version
            }
            Commit::NotRequired if f.input != Input::Committed => p.version,
            _ => return Ok((next, Hold)),
        };
        if r.run == Run::Uncertain {
            return Ok((next, Hold));
        }
        match next.account(p, r.run != Run::NotExecuted, f) {
            Ok(()) => {}
            Err(Error::Overflow) => return Err(Error::Overflow),
            Err(_) => return Ok((next, Hold)),
        }
        if r.observed_version < version {
            return Ok((next, Hold));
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
                if self.stop == Some(Stop::Cancel) {
                    Cancelled
                } else {
                    Blocked
                },
                Reason::Conflict,
            )
        } else if let Some(stop) = self.stop {
            Settle(
                if stop == Stop::Cancel {
                    Cancelled
                } else {
                    Paused
                },
                Reason::Stop(stop),
            )
        } else if let Some(halt) = r.halt {
            Settle(Paused, Reason::Halt(halt))
        } else if r.run != Run::Completed {
            Settle(Paused, Reason::Run(r.run))
        } else if r.commit == Commit::NotRequired || !next.initial_input_committed {
            Settle(Paused, Reason::NoCommit)
        } else if over {
            Settle(Paused, Reason::Limit)
        } else {
            match &r.check {
                Check::Before { budget_available } => {
                    let active_cap = p.reserved.active_ms.unwrap_or(u64::MAX);
                    if *budget_available
                        && next.consumed.active_ms < limits.active_ms
                        && f.usage.active_ms < active_cap
                    {
                        Decision::Check
                    } else {
                        Settle(Paused, Reason::Limit)
                    }
                }
                Check::Satisfied => Settle(Completed, Reason::Satisfied),
                Check::Incomplete { has_next, .. } => {
                    if next.no_progress >= limits.no_progress {
                        Settle(Paused, Reason::NoProgress)
                    } else if next.remaining(r.next_caps).is_err() {
                        Settle(Paused, Reason::Limit)
                    } else if !has_next {
                        Settle(Paused, Reason::NoStep)
                    } else {
                        Settle(Ready, Reason::Continue)
                    }
                }
                Check::Unknown | Check::Stale => Settle(Paused, Reason::UnverifiedCheck),
            }
        };
        Ok((next, decision))
    }

    /// This is a projection only. No check or Run may start on a stale snapshot.
    pub fn decide(&self, report: &Report) -> Result<Decision, Error> {
        Ok(self.evaluate(report)?.1)
    }

    fn finish(
        &mut self,
        attempt: u64,
        version: u64,
        phase: Phase,
        reason: Reason,
        receipt: Receipt,
    ) {
        if reason != Reason::Conflict {
            self.expected_version = version;
        }
        self.pending = None;
        self.phase = phase;
        self.last = Some(Settlement {
            attempt,
            version,
            phase,
            reason,
            stop: self.stop.take(),
            settled_revision: self.key.revision,
            receipt,
        });
    }

    fn same_goal_identity(&self, original: &Key) -> bool {
        original.session_id == self.key.session_id
            && original.instance == self.key.instance
            && original.goal_id == self.key.goal_id
    }

    fn matches_settlement_replay_key(&self, key: &Key, s: &Settlement) -> bool {
        s.settled_revision == self.key.revision
            && (key.revision == self.key.revision
                || key.revision.checked_add(1) == Some(self.key.revision))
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
        if self.pending.is_none()
            && self
                .confirmed(key, &r)
                .is_some_and(|s| self.matches_settlement_replay_key(key, s))
        {
            return Ok(self.clone());
        }
        let revision = self.next(key)?.key.revision;
        let p = self.attempt(r.attempt)?;
        let (mut next, action) = self.evaluate(&r)?;
        match action {
            Decision::Check => Err(Error::Illegal),
            Decision::Hold => {
                // Foreign, regressing, or self-contradictory receipts cannot establish lower
                // bounds for this attempt and must never lock out truthful manual `reconcile`.
                let known = match r.commit {
                    Commit::Confirmed { instance, version }
                        if instance != self.key.instance
                            || version <= p.version
                            || r.observed_version < version =>
                    {
                        None
                    }
                    Commit::NotRequired if r.observed_version < p.version => None,
                    _ if r.run == Run::NotExecuted
                        && (r.commit != Commit::NotRequired
                            || r.facts.is_some_and(|f| !valid_nonexecution(f))) =>
                    {
                        None
                    }
                    Commit::NotRequired if r.facts.is_some_and(|f| f.input == Input::Committed) => {
                        r.facts.map(|f| Facts {
                            input: Input::Unknown,
                            ..f
                        })
                    }
                    _ => r.facts,
                };
                self.block(key, r.attempt, known)
            }
            Decision::Settle(phase, reason) => {
                next.key.revision = revision;
                next.finish(
                    r.attempt,
                    r.observed_version,
                    phase,
                    reason,
                    Receipt::Automatic(r),
                );
                Ok(next)
            }
        }
    }

    pub fn reconcile(&self, key: &Key, v: Verification) -> Result<Self, Error> {
        if self.pending.is_none()
            && self.confirmed_reconcile(key, &v).is_some_and(|s| {
                s.settled_revision == self.key.revision
                    && key.revision.checked_add(1) == Some(self.key.revision)
            })
        {
            return Ok(self.clone());
        }
        let mut next = self.next(key)?;
        let p = self.attempt(v.attempt)?;
        if self.phase != Phase::Blocked || !v.quiescent || !v.history_and_effects_verified {
            return Err(Error::Unverified);
        }
        next.account(p, v.executed, v.facts)?;
        let phase = if self.stop == Some(Stop::Cancel) {
            Phase::Cancelled
        } else {
            Phase::Paused
        };
        next.finish(
            v.attempt,
            v.version,
            phase,
            Reason::Reconciled,
            Receipt::Manual(v),
        );
        Ok(next)
    }
}
