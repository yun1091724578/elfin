//! Adapter for one controlled RPC. The transport must close cleanly after the
//! unique terminal. A slow subscriber never owns the Engine's read credit.
use crate::api::DriverEvent;
use crate::domain::{Caps, Check, Commit, Facts, Halt, Input, Report, Run, Usage};
use crate::runtime::{fault, remote, Calls, Result};
use corin::core::{ManagedStreamSink, PushOutcome, TypedAsyncStream};
use elfin_contracts::wire_decode_error;
use elfin_ir::{goal::*, AgentEvent, AgentEventEnvelope, RunStatus, StopReason};
use std::time::Duration;
use tokio::time::{timeout, timeout_at, Instant};

pub const CLEANUP_MS: u64 = 500;
const SEND: Duration = Duration::from_millis(250);

pub async fn send(sink: &ManagedStreamSink, event: DriverEvent, until: Instant) -> Result<()> {
    let value = serde_json::to_value(event).map_err(|_| fault("encode"))?;
    if Instant::now() >= until
        || !matches!(
            timeout_at(until.min(Instant::now() + SEND), sink.send(value)).await,
            Ok(PushOutcome::Sent)
        )
    {
        return Err(fault("delivery_failed"));
    }
    Ok(())
}

pub fn refused(attempt: u64, version: u64) -> Report {
    Report {
        attempt,
        observed_version: version,
        run: Run::NotExecuted,
        commit: Commit::NotRequired,
        facts: Some(Facts {
            input: Input::NotSubmitted,
            usage: Usage::default(),
            cost_complete: true,
        }),
        halt: None,
        check: Check::Unknown,
        next_caps: Caps::default(),
    }
}

pub struct Observation {
    pub report: Report,
    pub refusal: Option<AdmissionRefusal>,
    pub slow: bool,
    pub error: Option<Box<corin::core::ErrorPayload>>,
}
impl Observation {
    pub fn rejected(owner: &Owner, version: u64, error: Box<corin::core::ErrorPayload>) -> Self {
        Self {
            report: refused(owner.attempt, version),
            refusal: None,
            slow: false,
            error: Some(error),
        }
    }
}
#[derive(Default)]
struct Decoder {
    run: Option<String>,
    seq: u64,
}
impl Decoder {
    fn envelope(&mut self, e: &AgentEventEnvelope, owner: &Owner) -> Result<()> {
        if e.v != 1 || e.session_id != owner.session_id || e.run_id.is_empty() || e.seq <= self.seq
        {
            return Err(fault("event_identity"));
        }
        match (&self.run, &e.event) {
            (
                None,
                AgentEvent::RunStarted {
                    session_id, run_id, ..
                },
            ) if session_id == &owner.session_id && run_id == &e.run_id && e.seq == 1 => {
                self.run = Some(e.run_id.clone())
            }
            (_, AgentEvent::RunStarted { .. }) => return Err(fault("duplicate_start")),
            (Some(id), _) if *id == e.run_id => {}
            _ => return Err(fault("missing_start")),
        }
        self.seq = e.seq;
        Ok(())
    }
    fn terminal(
        &mut self,
        e: &AgentEventEnvelope,
        ev: RunEvidence,
        owner: &Owner,
        version: u64,
    ) -> Result<Report> {
        self.envelope(e, owner)?;
        let r = e.terminal_result().ok_or_else(|| fault("missing_result"))?;
        if r.event_seq_start != 1
            || r.event_seq_end != e.seq
            || ev.owner != *owner
            || r.session_id != owner.session_id
            || r.run_id != e.run_id
            || !match (&e.event, r.status) {
                (AgentEvent::RunCompleted { .. }, RunStatus::Completed) => {
                    r.error.is_none()
                        && r.budget_reason.is_none()
                        && r.stop_reason
                            .is_some_and(|s| !matches!(s, StopReason::Error | StopReason::Aborted))
                }
                (AgentEvent::RunFailed { error, .. }, RunStatus::Failed) => {
                    r.error.as_ref() == Some(error)
                        && r.budget_reason.is_none()
                        && r.stop_reason.is_none()
                }
                (AgentEvent::RunCancelled { .. }, RunStatus::Cancelled) => {
                    r.error.is_none() && r.budget_reason.is_none() && r.stop_reason.is_none()
                }
                (AgentEvent::RunBudgetExceeded { reason, .. }, RunStatus::BudgetExceeded) => {
                    r.error.is_none() && r.budget_reason == Some(*reason) && r.stop_reason.is_none()
                }
                _ => false,
            }
        {
            return Err(fault("terminal_identity"));
        }
        let mut report = refused(owner.attempt, version);
        report.commit = match ev.commit {
            CommitOutcome::Confirmed { instance, version } => {
                Commit::Confirmed { instance, version }
            }
            CommitOutcome::NotRequired => Commit::NotRequired,
            CommitOutcome::Unconfirmed => Commit::Unconfirmed,
        };
        report.run = match r.status {
            RunStatus::Completed if r.stop_reason == Some(StopReason::Stop) => Run::Completed,
            RunStatus::Completed => Run::NeedsHuman,
            RunStatus::Failed => Run::Failed,
            RunStatus::Cancelled => Run::Cancelled,
            RunStatus::BudgetExceeded => Run::BudgetExceeded,
        };
        if ev.blockers.contains(&ExecutionBlocker::GuardExhausted) {
            report.run = Run::GuardExhausted;
        }
        if ev
            .blockers
            .iter()
            .any(|b| *b != ExecutionBlocker::GuardExhausted)
        {
            report.run = Run::Uncertain;
        }
        if !r.unconsumed_steers.is_empty() {
            report.halt = Some(Halt::UnconsumedInput);
        }
        let cost = r.usage.cost.as_ref().map_or(0.0, |c| c.total * 1_000_000.0);
        if ev.cost_complete && r.turns > 0 && cost == 0.0 {
            return Err(fault("missing_cost"));
        }
        if !cost.is_finite() || cost < 0.0 || cost >= u64::MAX as f64 {
            return Err(fault("invalid_cost"));
        }
        report.facts = Some(Facts {
            input: match ev.initial_input_observation {
                InitialInputObservation::Committed => Input::Committed,
                InitialInputObservation::NotSubmitted => Input::NotSubmitted,
                InitialInputObservation::Unknown => Input::Unknown,
            },
            cost_complete: ev.cost_complete,
            usage: Usage {
                turns: r.turns,
                tools: r.tool_calls,
                active_ms: 0,
                cost_microusd: cost.ceil() as u64,
            },
        });
        Ok(report)
    }
}

async fn drain(
    stream: &mut TypedAsyncStream<ControlledEvent>,
    owner: &Owner,
    version: u64,
    sink: &ManagedStreamSink,
    until: Instant,
    slow: &mut bool,
    decoder: &mut Decoder,
) -> Result<Observation> {
    let mut unconsumed = Vec::new();
    let (mut report, refusal) = loop {
        let frame = match stream.next().await {
            Ok(Some(frame)) => frame,
            Ok(None) => return Err(fault("missing_terminal")),
            Err(err) if wire_decode_error(&err).is_some() => return Err(fault("invalid_frame")),
            Err(err) => {
                let error = remote(err);
                if decoder.run.is_none() && error.certainty == "not_executed" {
                    return Ok(Observation::rejected(owner, version, error));
                }
                return Err(error);
            }
        };
        match frame {
            ControlledEvent::Refused { owner: id, reason }
                if id == *owner && decoder.run.is_none() =>
            {
                break (refused(owner.attempt, version), Some(reason))
            }
            ControlledEvent::Terminal { event, evidence } => {
                let report = decoder.terminal(&event, evidence, owner, version)?;
                if let Some(r) = event.terminal_result() {
                    unconsumed.clone_from(&r.unconsumed_steers);
                }
                break (report, None);
            }
            ControlledEvent::Event(event) if !event.is_terminal() => {
                decoder.envelope(&event, owner)?;
                if !*slow
                    && send(
                        sink,
                        DriverEvent::Engine {
                            attempt: owner.attempt,
                            event,
                        },
                        until,
                    )
                    .await
                    .is_err()
                {
                    *slow = true;
                    return Err(fault("delivery_failed"));
                }
            }
            _ => return Err(fault("invalid_sequence")),
        }
    };
    let error = match timeout(Duration::from_secs(1), stream.next()).await {
        Ok(Ok(None)) => None,
        Ok(Err(err)) if wire_decode_error(&err).is_none() => Some(remote(err)),
        _ => Some(fault("invalid_tail")),
    };
    let broken_tail = error.is_some();
    let error = if !unconsumed.is_empty() {
        let source = error.as_ref().map(|e| e.to_json());
        Some(Box::new((*fault("unconsumed_input")).with_detail(
            serde_json::json!({"unconsumed_steers":unconsumed,"source":source}),
        )))
    } else {
        error
    };
    if broken_tail {
        report.run = Run::Uncertain;
    }
    Ok(Observation {
        report,
        refusal,
        slow: *slow,
        error,
    })
}

pub async fn receive(
    calls: &Calls,
    mut stream: TypedAsyncStream<ControlledEvent>,
    owner: &Owner,
    version: u64,
    sink: &ManagedStreamSink,
    until: Instant,
) -> Result<Observation> {
    let mut slow = false;
    let mut decoder = Decoder::default();
    let result = drain(
        &mut stream,
        owner,
        version,
        sink,
        until,
        &mut slow,
        &mut decoder,
    )
    .await;
    if !slow {
        return result;
    }
    calls.live()?;
    let cancel = async {
        let _ = calls
            .engine(Duration::from_millis(200))
            .cancel_attempt(owner.clone())
            .await;
    };
    let (_, outcome) = tokio::join!(
        cancel,
        timeout(
            Duration::from_millis(CLEANUP_MS),
            drain(
                &mut stream,
                owner,
                version,
                sink,
                until,
                &mut slow,
                &mut decoder
            )
        )
    );
    let mut observed = outcome.map_err(|_| fault("drain_timeout"))??;
    observed.report.halt = Some(Halt::SlowConsumer);
    Ok(observed)
}
