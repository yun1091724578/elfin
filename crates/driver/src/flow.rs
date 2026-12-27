//! A single explicit invocation owns dispatch authority. This module never
//! derives it from a reloaded pending attempt.
use crate::{
    api::{DriverEvent, Start},
    domain::*,
    runtime::{fault, invalid, owner, Calls, Lease, Result},
    stream::{self, Observation, CLEANUP_MS},
};
use corin::core::{CancelToken, ManagedTypedStreamSink};
use elfin_ir::{
    goal::{AdmissionRefusal, Change, ControlledRun},
    RunRequest, TurnBudget,
};
use std::time::Duration;
use tokio::time::{timeout_at, Instant};

fn millis(d: Duration) -> u64 {
    d.as_millis().try_into().unwrap_or(u64::MAX)
}
fn remaining(deadline: Instant) -> u64 {
    millis(deadline.saturating_duration_since(Instant::now()))
}
fn bounded(caps: Caps, deadline: Instant) -> Caps {
    caps.intersect(Caps {
        active_ms: Some(remaining(deadline)),
        ..Caps::default()
    })
}
fn request(g: &Goal, attempt: u64, caps: Caps) -> ControlledRun {
    let id = &g.key().session_id;
    let mut request = if g.initial_input_committed() {
        RunRequest::resume(id)
    } else {
        RunRequest::user_text(id, g.definition().objective.clone())
    };
    request.budget = Some(TurnBudget {
        max_wall_time_ms: caps.active_ms,
        max_turns: caps.turns,
        max_tool_calls: caps.tools,
        max_cost_usd: caps.cost_microusd.map(|x| x as f64 / 1e6),
    });
    ControlledRun {
        owner: owner(g, attempt),
        version: g.expected_version(),
        request,
    }
}

pub async fn drive(
    mut calls: Calls,
    lease: Lease,
    req: Start,
    sink: &ManagedTypedStreamSink<DriverEvent>,
) -> Result<()> {
    let started = Instant::now();
    let permit = calls
        .service
        .host
        .enter(&req.key)
        .ok_or_else(|| fault("host_busy"))?;
    calls.revoked = Some(permit.revoked.clone());
    tokio::select! {biased;
        _ = permit.revoked.cancelled()=>Err(fault("revoked")),
        result=drive_admitted(calls,lease,req,sink,started)=>result,
    }
}

async fn drive_admitted(
    calls: Calls,
    lease: Lease,
    req: Start,
    sink: &ManagedTypedStreamSink<DriverEvent>,
    started: Instant,
) -> Result<()> {
    let (old, v) = calls.read(&req.key).await?;
    if v != req.version
        || old.key() != &req.key
        || !calls.service.host.quiescent(&req.key.session_id)
    {
        return Err(fault("start_conflict"));
    }
    let caps = calls.caps(&old)?;
    let time = old
        .definition()
        .limits
        .active_ms
        .saturating_sub(old.consumed().active_ms)
        .min(caps.active_ms.unwrap_or(u64::MAX));
    let deadline = started
        .checked_add(Duration::from_millis(time))
        .ok_or_else(|| fault("invalid_deadline"))?;
    let deadline = if let Some(ms) = calls.parent.deadline_ms() {
        deadline.min(Instant::now() + Duration::from_millis(ms.min(time)))
    } else {
        deadline
    };
    if remaining(deadline) <= CLEANUP_MS {
        return Err(fault("exhausted"));
    }
    let mut active_attempt = None;
    let outcome = timeout_at(deadline, async {
        calls.history(&req.key, v).await?;
        let mut ready = old.start(&req.key, v, caps).map_err(invalid)?;
        calls.save(Some(&old), &ready, Change::Start).await?;
        let send_until = deadline - Duration::from_millis(CLEANUP_MS);
        stream::send(
            sink,
            DriverEvent::Started {
                drive_id: lease.active.id.to_string(),
                key: ready.key().clone(),
            },
            send_until,
        )
        .await?;
        let mut since = started;
        loop {
            calls.live()?;
            if !calls.service.host.quiescent(&ready.key().session_id) {
                return Err(fault("writers_active"));
            }
            let caps = calls.caps(&ready)?;
            bounded(caps, deadline)
                .dispatch(Caps::default(), 0, CLEANUP_MS)
                .map_err(invalid)?;
            let begun = ready
                .begin(ready.key(), ready.expected_version(), caps)
                .map_err(invalid)?;
            let pending = begun.pending().ok_or_else(|| fault("missing_attempt"))?;
            // This is the only path from Begin to Run. Never retry a failed Begin.
            active_attempt = Some(pending.attempt);
            calls.save(Some(&ready), &begun, Change::Begin).await?;
            let attempt = pending.attempt;
            let observed = dispatch(&calls, &begun, pending, sink, deadline, since).await;
            let mut observation = match observed {
                Ok(o) => o,
                Err(error) => {
                    // If the parent still lives, preserve the orphan explicitly.
                    if calls.live().is_ok() {
                        if let Ok((g, _)) = calls.read(begun.key()).await {
                            if let Ok(next) = g.block(g.key(), attempt, None) {
                                let _ =
                                    calls.save(Some(&g), &next, Change::Block { attempt }).await;
                            }
                        }
                    }
                    return Err(error);
                }
            };
            let (next, sampled) = settle(
                &calls,
                &lease,
                begun.key(),
                &mut observation.report,
                since,
                deadline,
            )
            .await
            .map_err(|settlement| {
                // The original stream may already have returned user input.
                // Keep it deliverable even if accounting cannot be confirmed.
                let Some(mut error) = observation
                    .error
                    .take()
                    .filter(|e| e.code == "driver.unconsumed_input")
                else {
                    return settlement;
                };
                error.detail["settlement"] = serde_json::json!({
                    "error": settlement.error,
                    "code": settlement.code,
                    "category": settlement.category,
                    "certainty": settlement.certainty,
                    "retry": settlement.retry,
                    "detail": settlement.detail
                });
                error.detail["attempt"] = attempt.into();
                error
            })?;
            if let Some(error) = observation.error {
                return Err(error);
            }
            if observation.slow {
                return Err(fault("delivery_failed"));
            }
            if let Some(reason) = observation.refusal {
                stream::send(sink, DriverEvent::Refused { attempt, reason }, deadline).await?;
            }
            if next.pending().is_none() {
                stream::send(
                    sink,
                    DriverEvent::RoundSettled {
                        attempt,
                        goal: Box::new(next.snapshot()),
                    },
                    deadline,
                )
                .await?;
            }
            if next.phase() != Phase::Ready || remaining(deadline) <= CLEANUP_MS {
                return stream::send(
                    sink,
                    DriverEvent::Finished {
                        goal: Box::new(next.snapshot()),
                    },
                    deadline,
                )
                .await;
            }
            // Preserve the exact CAS witness. A concurrent stop wins against
            // this revision without a refresh-and-retry of Begin.
            calls.live()?;
            let (check, v) = calls.read(next.key()).await?;
            if check != next || v != next.expected_version() {
                if matches!(check.phase(), Phase::Paused | Phase::Cancelled) {
                    return stream::send(
                        sink,
                        DriverEvent::Finished {
                            goal: Box::new(check.snapshot()),
                        },
                        deadline,
                    )
                    .await;
                }
                return Err(fault("round_conflict"));
            }
            ready = next;
            since = sampled;
        }
    })
    .await
    .map_err(|_| fault("deadline"))?;
    outcome.map_err(|e| {
        // A nested refusal says nothing about earlier commits in this Drive.
        if e.certainty == "not_executed" || e.retry != "never" || !e.code.starts_with("driver.") {
            Box::new((*fault("downstream")).with_detail(serde_json::json!({
                "drive_id":lease.active.id.to_string(), "attempt":active_attempt,
                "source":{"error":e.error,"code":e.code,"category":e.category,
                          "certainty":e.certainty,"retry":e.retry,"detail":e.detail}
            })))
        } else {
            e
        }
    })
}

async fn dispatch(
    calls: &Calls,
    g: &Goal,
    p: Pending,
    sink: &ManagedTypedStreamSink<DriverEvent>,
    deadline: Instant,
    since: Instant,
) -> Result<Observation> {
    let (current, v) = calls.read(g.key()).await?;
    if !matches!(current.state(),GoalState::InFlight{pending,..} if *pending==p) {
        return Err(fault("attempt_changed"));
    }
    if !calls.service.host.quiescent(&g.key().session_id) {
        return Err(fault("writers_active"));
    }
    let caps = calls.caps(g).ok().and_then(|c| {
        p.reserved
            .dispatch(bounded(c, deadline), millis(since.elapsed()), CLEANUP_MS)
            .ok()
    });
    let reason = if current.stop() == Some(Stop::Cancel) {
        Some(AdmissionRefusal::CancelledBeforeStart)
    } else if v != p.version {
        Some(AdmissionRefusal::VersionConflict)
    } else if caps.is_none() {
        Some(AdmissionRefusal::BudgetUnavailable)
    } else {
        None
    };
    if let Some(reason) = reason {
        return Ok(Observation {
            report: stream::refused(p.attempt, v),
            refusal: Some(reason),
            slow: false,
            error: None,
        });
    }
    let request = request(g, p.attempt, caps.ok_or_else(|| fault("exhausted"))?);
    let identity = request.owner.clone();
    calls.live()?;
    let stream = match calls
        .engine(deadline.saturating_duration_since(Instant::now()))
        .run_stream(request)
        .map_err(crate::runtime::remote)
    {
        Ok(stream) => stream,
        Err(error) if error.certainty == "not_executed" => {
            return Ok(Observation::rejected(&identity, p.version, error))
        }
        Err(error) => return Err(error),
    };
    stream::receive(
        calls,
        stream,
        &identity,
        p.version,
        sink,
        deadline - Duration::from_millis(CLEANUP_MS),
    )
    .await
}

async fn settle(
    calls: &Calls,
    lease: &Lease,
    key: &Key,
    r: &mut Report,
    since: Instant,
    deadline: Instant,
) -> Result<(Goal, Instant)> {
    let attempt = r.attempt;
    let (mut g, mut version) = calls.read(key).await?;
    // Confirmation authenticates a version, not message pairing. Verify the
    // same history before checking the objective or releasing its reservation.
    if matches!(r.commit, Commit::Confirmed { version: v, .. } if v == version) {
        if calls.history(key, version).await.is_err() {
            r.run = Run::Uncertain;
        }
        // A stop may have committed while the diagnostic ran.
        (g, version) = calls.read(key).await?;
    }
    let mut checked = false;
    for _ in 0..5 {
        if g.pending().is_none_or(|p| p.attempt != attempt) {
            return Err(fault("attempt_changed"));
        }
        let sampled = Instant::now();
        r.observed_version = version;
        if let Some(f) = &mut r.facts {
            f.usage.active_ms = millis(sampled.duration_since(since));
        }
        if let Ok(caps) = calls.caps(&g) {
            r.next_caps = bounded(caps, deadline);
        } else {
            r.halt = Some(Halt::Permission);
        }
        if !calls.service.host.quiescent(&key.session_id) {
            r.run = Run::Uncertain;
        }
        let available = g
            .pending()
            .and_then(|p| p.reserved.active_ms)
            .unwrap_or(0)
            .saturating_sub(millis(sampled.duration_since(since)))
            .min(r.next_caps.active_ms.unwrap_or(0))
            .min(remaining(deadline));
        let window = available.saturating_sub(CLEANUP_MS);
        if checked && window == 0 {
            r.check = Check::Stale;
        }
        if !checked {
            r.check = Check::Before {
                budget_available: window > 0,
            };
            if g.decide(r).map_err(invalid)? == Decision::Check {
                checked = true;
                let cancel = CancelToken::link_all([calls.parent.cancel(), &lease.active.check]);
                if cancel.is_cancelled() {
                    r.check = Check::Unknown;
                } else {
                    let until = sampled + Duration::from_millis(window);
                    let job = calls.service.host.check(
                        crate::api::CheckRequest {
                            key: g.key().clone(),
                            attempt,
                            committed_version: version,
                            deadline: until,
                            definition: g.definition().clone(),
                        },
                        cancel.clone(),
                    );
                    tokio::pin!(job);
                    // Business cancellation leaves the parent alive for accounting.
                    let result = tokio::select! {biased;
                        _=cancel.cancelled()=>timeout_at(until.min(Instant::now()+Duration::from_millis(200)), &mut job).await.ok(),
                        result=timeout_at(until,&mut job)=>result.ok(),
                    };
                    match result {
                        Some(Check::Before { .. }) => r.check = Check::Unknown,
                        Some(check) if Instant::now() < until => r.check = check,
                        _ => {
                            cancel.cancel();
                            r.run = Run::Uncertain;
                            r.check = Check::Unknown;
                        }
                    }
                }
                (g, version) = calls.read(key).await?;
                continue;
            }
        }
        let next = g.settle(g.key(), r.clone()).map_err(invalid)?;
        let change = if next.pending().is_some() {
            Change::Block { attempt }
        } else if next.last().is_some_and(|s| s.reason == Reason::Conflict) {
            Change::Conflict {
                attempt,
                observed_version: version,
            }
        } else {
            Change::Settle { attempt }
        };
        match calls.save(Some(&g), &next, change).await {
            Ok(()) => return Ok((next, sampled)),
            Err(error) => {
                let (fresh, v) = calls.read(key).await?;
                if fresh == next {
                    // Readback proves accounting, but only a direct CAS acknowledgement
                    // can authorize another Begin in this invocation.
                    if fresh.phase() == Phase::Ready {
                        return Err(error);
                    }
                    return Ok((fresh, sampled));
                }
                if fresh.pending() != g.pending() {
                    return Err(error);
                }
                if fresh.stop() == g.stop() && v <= version {
                    // Only persist lower bounds already sanitized by Goal. A lost
                    // acknowledgement never authorizes another Settle or Run.
                    let known = match next.pending() {
                        Some(p) => p.known,
                        None => r.facts,
                    };
                    if let Ok(blocked) = fresh.block(fresh.key(), attempt, known) {
                        let _ = calls
                            .save(Some(&fresh), &blocked, Change::Block { attempt })
                            .await;
                    }
                    return Err(error);
                }
                g = fresh;
                version = v;
            }
        }
    }
    Err(fault("settlement_conflict"))
}
