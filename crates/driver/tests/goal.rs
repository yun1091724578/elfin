use elfin_driver::domain::*;

fn goal() -> Goal {
    Goal::create(
        "s".into(),
        1,
        10,
        0,
        Definition {
            objective: "Fix parser".into(),
            checker: "suite".into(),
            scope: "src".into(),
            limits: Limits {
                rounds: 5,
                active_ms: 1000,
                no_progress: 3,
                total_turns: None,
                total_tools: None,
                total_cost_microusd: None,
            },
        },
    )
    .unwrap()
}

fn goal_with_limits(limits: Limits) -> Goal {
    Goal::create(
        "s".into(),
        1,
        10,
        0,
        Definition {
            limits,
            ..goal().definition().clone()
        },
    )
    .unwrap()
}

fn begin(g: &Goal) -> Goal {
    g.begin(g.key(), g.expected_version(), Caps::default())
        .unwrap()
}

fn report(g: &Goal) -> Report {
    let version = g.expected_version() + 1;
    Report {
        attempt: g.pending().unwrap().attempt,
        observed_version: version,
        commit: Commit::Confirmed {
            instance: 1,
            version,
        },
        run: Run::Completed,
        facts: Some(Facts {
            input: if g.initial_input_committed() {
                Input::NotSubmitted
            } else {
                Input::Committed
            },
            usage: Usage {
                turns: 1,
                tools: 1,
                active_ms: 10,
                cost_microusd: 30000,
            },
            cost_complete: true,
        }),
        halt: None,
        check: Check::Satisfied,
        next_caps: Caps::default(),
    }
}

fn stop(g: &Goal, action: Stop) -> Goal {
    g.control(
        g.key(),
        Control {
            selected: Some(1),
            active: Some(1),
            action,
        },
    )
    .unwrap()
}

fn settle(g: &Goal, r: Report) -> Goal {
    g.settle(g.key(), r).unwrap()
}

fn incomplete(id: &str) -> Check {
    Check::Incomplete {
        failure: Failure::new(vec![(id.into(), "eq".into())]).unwrap(),
        has_next: true,
    }
}

fn terminal_rejects(g: &Goal) {
    assert!(g.start(g.key(), 0, Caps::default()).is_err());
    assert!(g
        .begin(g.key(), g.expected_version(), Caps::default())
        .is_err());
    assert_eq!(stop(g, Stop::Cancel), *g);
}

#[test]
fn explicit_start_stale_controls_and_round_boundaries() {
    let fresh = goal();
    let g = fresh.start(fresh.key(), 2, Caps::default()).unwrap();
    assert_eq!(g.key().revision, fresh.key().revision + 1);
    assert!(g.begin(g.key(), 0, Caps::default()).is_err());
    assert!(g.begin(fresh.key(), 2, Caps::default()).is_err());
    let none = Control {
        selected: None,
        active: None,
        action: Stop::Cancel,
    };
    assert_eq!(g.control(fresh.key(), none), Err(Error::Conflict));
    let p = begin(&g);
    for (selected, active) in [(None, Some(1)), (Some(1), None), (Some(1), Some(2))] {
        assert_eq!(
            p.control(
                p.key(),
                Control {
                    selected,
                    active,
                    ..none
                }
            ),
            Err(Error::Conflict)
        );
    }
    for key in [
        Key {
            instance: 2,
            ..p.key().clone()
        },
        Key {
            session_id: "other".into(),
            ..p.key().clone()
        },
        Key {
            goal_id: 42,
            ..p.key().clone()
        },
    ] {
        assert!(p.control(&key, none).is_err());
    }
    assert!(p.start(p.key(), 2, Caps::default()).is_err());
    assert!(p.begin(p.key(), 2, Caps::default()).is_err());
    let pause = stop(&g, Stop::Pause);
    assert_eq!(pause.phase(), Phase::Paused);
    assert_eq!(stop(&pause, Stop::Pause), pause);
    assert!(pause.begin(g.key(), 2, Caps::default()).is_err());
    assert_eq!(
        pause
            .start(pause.key(), 3, Caps::default())
            .unwrap()
            .expected_version(),
        3
    );
    terminal_rejects(&stop(&pause, Stop::Cancel));
}

#[test]
fn priority_and_precheck_share_one_table() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.check = Check::Before {
        budget_available: true,
    };
    assert_eq!(p.decide(&r), Ok(Decision::Check));
    assert_eq!(p.settle(p.key(), r.clone()), Err(Error::Illegal));
    let pause = stop(&p, Stop::Pause);
    assert_eq!(settle(&pause, r.clone()).phase(), Phase::Paused);
    let cancel = stop(&pause, Stop::Cancel);
    assert_eq!(stop(&cancel, Stop::Pause), cancel);
    assert_eq!(cancel.pending(), p.pending());
    assert!(cancel.settle(p.key(), r.clone()).is_err());
    for run in [
        Run::BudgetExceeded,
        Run::GuardExhausted,
        Run::NeedsHuman,
        Run::Failed,
        Run::UnknownBlocker,
        Run::Cancelled,
    ] {
        let r = Report { run, ..report(&p) };
        let paused = settle(&p, r);
        assert_eq!(paused.phase(), Phase::Paused);
        assert!(paused.initial_input_committed());
    }
    for halt in [
        Halt::SlowConsumer,
        Halt::UnconsumedInput,
        Halt::Permission,
        Halt::Workspace,
    ] {
        assert_eq!(
            settle(
                &p,
                Report {
                    halt: Some(halt),
                    ..report(&p)
                }
            )
            .phase(),
            Phase::Paused
        );
    }
    for check in [
        Check::Unknown,
        Check::Stale,
        Check::Before {
            budget_available: false,
        },
    ] {
        assert_eq!(
            settle(
                &p,
                Report {
                    check,
                    ..report(&p)
                }
            )
            .phase(),
            Phase::Paused
        );
    }
    let done = settle(&cancel, report(&p));
    assert_eq!(done.phase(), Phase::Cancelled);
    assert_eq!(done.last().unwrap().stop, Some(Stop::Cancel));
    assert_eq!(done.stop(), None);
    r.run = Run::Uncertain;
    let blocked = settle(&cancel, r);
    assert_eq!(blocked.phase(), Phase::Blocked);
    assert_eq!(blocked.stop(), Some(Stop::Cancel));
    assert!(blocked.pending().is_some());
}

#[test]
fn input_is_monotone_and_unknown_never_authorizes_replay() {
    for history in [false, true] {
        let mut snap = goal().snapshot();
        snap.initial_input_committed = history;
        let g = Goal::from_snapshot(snap).unwrap();
        let p = begin(&g);
        for input in [Input::Committed, Input::NotSubmitted, Input::Unknown] {
            let mut r = report(&p);
            r.facts.as_mut().unwrap().input = input;
            let next = settle(&p, r.clone());
            assert_eq!(
                next.initial_input_committed(),
                history || input == Input::Committed
            );
            assert_eq!(
                next.phase(),
                match input {
                    Input::Unknown => Phase::Blocked,
                    Input::NotSubmitted if !history => Phase::Paused,
                    _ => Phase::Completed,
                }
            );
            r.commit = Commit::NotRequired;
            r.observed_version = 0;
            let next = settle(&p, r);
            assert_eq!(next.pending().is_some(), input != Input::NotSubmitted);
            if next.pending().is_none() {
                assert_eq!(next.consumed().cost_microusd, 30000);
                assert_eq!(next.phase(), Phase::Paused);
            }
        }
        for commit in [
            Commit::Unconfirmed,
            Commit::Confirmed {
                instance: 2,
                version: 1,
            },
            Commit::Confirmed {
                instance: 1,
                version: 0,
            },
        ] {
            assert!(settle(
                &p,
                Report {
                    commit,
                    ..report(&p)
                }
            )
            .pending()
            .is_some());
        }
        assert!(settle(
            &p,
            Report {
                facts: None,
                ..report(&p)
            }
        )
        .pending()
        .is_some());
    }
}

#[test]
fn replacement_and_lost_settlement_reply() {
    let p = begin(&goal());
    let r = report(&p);
    let done = settle(&p, r.clone());
    terminal_rejects(&done);
    assert_eq!(settle(&done, r.clone()), done);
    assert!(done
        .settle(
            done.key(),
            Report {
                check: Check::Unknown,
                ..r.clone()
            }
        )
        .is_err());
    for old in [done, stop(&goal(), Stop::Cancel)] {
        let replace = |g: &Goal| g.replace(old.key(), 7, 11, goal().definition().clone(), true);
        assert!(old
            .replace(old.key(), 7, 10, goal().definition().clone(), true)
            .is_err());
        assert!(old
            .replace(old.key(), 7, 11, goal().definition().clone(), false)
            .is_err());
        let fresh = replace(&old).unwrap();
        assert_eq!(fresh.expected_version(), 7);
        assert_eq!(fresh.key().revision, old.key().revision + 1);
        assert_eq!(fresh.consumed(), Usage::default());
        assert!(!fresh.initial_input_committed() && fresh.last().is_none());
        assert!(replace(&fresh).is_err());
        assert!(fresh.settle(old.key(), r.clone()).is_err());
        assert!(fresh
            .control(
                old.key(),
                Control {
                    active: None,
                    selected: None,
                    action: Stop::Cancel
                }
            )
            .is_err());
    }
    for g in [goal(), p, stop(&goal(), Stop::Pause)] {
        assert!(g
            .replace(g.key(), 1, 11, goal().definition().clone(), true)
            .is_err());
    }
}

#[test]
fn known_conflict_is_distinct_from_blocked_and_no_execution_releases_round() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.observed_version = 8;
    let conflict = settle(&p, r.clone());
    assert!(conflict.pending().is_none());
    assert_eq!(conflict.state(), &GoalState::Conflict);
    assert_eq!(conflict.phase(), Phase::Conflict);
    assert_eq!(conflict.expected_version(), 0);
    assert_eq!(conflict.rounds(), 1);
    assert!(conflict
        .replace(conflict.key(), 8, 11, goal().definition().clone(), true)
        .is_err());
    // Conflict carries no in-flight attempt: reconcile/abandon fail while explicit start succeeds.
    assert!(conflict
        .abandon(conflict.key(), r.attempt, 8, true, "not blocked".into())
        .is_err());
    assert_eq!(
        conflict
            .start(conflict.key(), 8, Caps::default())
            .unwrap()
            .rounds(),
        1
    );
    assert_eq!(stop(&conflict, Stop::Cancel).phase(), Phase::Cancelled);
    assert_eq!(
        settle(&stop(&p, Stop::Cancel), r.clone()).phase(),
        Phase::Cancelled
    );
    r.run = Run::NotExecuted;
    r.commit = Commit::NotRequired;
    r.observed_version = 0;
    assert!(settle(&p, r.clone()).pending().is_some());
    r.facts = Some(Facts {
        usage: Usage::default(),
        cost_complete: true,
        input: Input::NotSubmitted,
    });
    let paused = settle(&p, r.clone());
    assert_eq!((paused.rounds(), paused.phase()), (0, Phase::Paused));
    assert_eq!(settle(&stop(&p, Stop::Cancel), r).phase(), Phase::Cancelled);
}

#[test]
fn recovery_requires_proof_and_abandon_is_irreversible() {
    let p = begin(&goal());
    let r = report(&p);
    let v = Verification {
        attempt: r.attempt,
        version: 2,
        quiescent: true,
        executed: true,
        history_and_effects_verified: true,
        facts: r.facts.unwrap(),
    };
    assert!(p.reconcile(p.key(), v).is_err());
    assert!(p.block(p.key(), 99, None).is_err());
    let g = p.block(p.key(), r.attempt, r.facts).unwrap();
    assert!(matches!(g.state(), GoalState::Blocked { .. }));
    assert!(g.start(g.key(), 2, Caps::default()).is_err());
    assert!(g.settle(g.key(), r.clone()).is_err());
    for bad in [
        Verification {
            quiescent: false,
            ..v
        },
        Verification {
            history_and_effects_verified: false,
            ..v
        },
        Verification { attempt: 3, ..v },
        Verification {
            facts: Facts {
                input: Input::NotSubmitted,
                ..v.facts
            },
            ..v
        },
    ] {
        assert!(g.reconcile(g.key(), bad).is_err());
    }
    let paused = g.reconcile(g.key(), v).unwrap();
    assert_eq!(paused.phase(), Phase::Paused);
    assert_eq!(paused.consumed(), v.facts.usage);
    assert!(paused.reconcile(paused.key(), v).is_err());
    let cancelled = stop(&g, Stop::Cancel);
    assert_eq!(
        cancelled.reconcile(cancelled.key(), v).unwrap().phase(),
        Phase::Cancelled
    );
    assert!(g
        .abandon(g.key(), v.attempt, 2, false, "unknown".into())
        .is_err());
    let abandoned = g
        .abandon(g.key(), v.attempt, 2, true, "unknown".into())
        .unwrap();
    terminal_rejects(&abandoned);
    assert!(abandoned.pending().is_none());
    assert_eq!(
        abandoned.abandoned(),
        Some((g.pending().unwrap(), "unknown"))
    );
    assert!(abandoned
        .replace(abandoned.key(), 2, 11, goal().definition().clone(), true)
        .is_err());
}

#[test]
fn rounds_turns_host_caps_cleanup_and_exact_completion() {
    let mut g = goal_with_limits(Limits {
        rounds: 2,
        total_turns: Some(5),
        ..goal().definition().limits
    });
    let engine = Caps {
        turns: Some(3),
        ..Caps::default()
    };
    for turns in [3, 2] {
        let p = g.begin(g.key(), g.expected_version(), engine).unwrap();
        let reserved = p.pending().unwrap().reserved;
        assert_eq!(reserved.turns, Some(turns));
        assert!(reserved.dispatch(Caps::default(), 990, 10).is_err());
        assert_eq!(
            reserved
                .dispatch(
                    Caps {
                        active_ms: Some(200),
                        ..engine
                    },
                    1,
                    10
                )
                .unwrap()
                .active_ms,
            Some(190)
        );
        let mut r = report(&p);
        r.facts.as_mut().unwrap().usage.turns = turns;
        if turns == 2 {
            assert_eq!(settle(&p, r.clone()).phase(), Phase::Completed);
            r.facts.as_mut().unwrap().usage.turns = 3;
            assert_eq!(settle(&p, r.clone()).phase(), Phase::Paused);
            r.facts.as_mut().unwrap().usage.turns = 2;
        }
        r.check = incomplete("parser");
        g = settle(&p, r);
    }
    assert_eq!(
        (g.rounds(), g.consumed().turns, g.phase()),
        (2, 5, Phase::Paused)
    );
    assert!(g.start(g.key(), 2, engine).is_err());
    let cancelled = stop(&g, Stop::Cancel);
    let new = cancelled
        .replace(cancelled.key(), 2, 11, goal().definition().clone(), true)
        .unwrap();
    for caps in [
        Caps {
            turns: Some(0),
            ..engine
        },
        Caps {
            tools: Some(0),
            ..engine
        },
        Caps {
            cost_microusd: Some(0),
            ..engine
        },
        Caps {
            active_ms: Some(0),
            ..engine
        },
    ] {
        assert_eq!(new.begin(new.key(), 2, caps), Err(Error::Exhausted));
    }
    assert_eq!(begin(&new).consumed(), Usage::default());
}

#[test]
fn recomputation_uses_elapsed_interval_once_and_preserves_previous_settlements() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.check = incomplete("x");
    let discarded = settle(&p, r.clone());
    assert_eq!(discarded.consumed().active_ms, 10);
    let paused = stop(&p, Stop::Pause);
    r.facts.as_mut().unwrap().usage.active_ms = 17;
    let saved = settle(&paused, r.clone());
    assert_eq!(saved.no_progress(), 1);
    assert!(saved.confirmed(p.key(), &r).is_some());
    assert!(saved
        .confirmed(
            &Key {
                instance: 99,
                ..p.key().clone()
            },
            &r
        )
        .is_none());
    assert_eq!(saved.consumed().active_ms, 17);
    assert_eq!(saved.consumed().cost_microusd, 30000);
    let resumed = saved.start(saved.key(), 1, Caps::default()).unwrap();
    let p2 = begin(&resumed);
    assert!(p2.settle(p2.key(), r).is_err());
    assert_eq!(p2.pending().unwrap().reserved.active_ms, Some(983));
    let done = settle(&p2, report(&p2));
    assert_eq!(done.consumed().active_ms, 27);
}

#[test]
fn partial_cost_is_sticky_and_a_required_gap_holds_the_reservation() {
    let mut g = goal();
    for (cost, complete) in [(30000, true), (0, false), (20000, true)] {
        let p = begin(&g);
        let mut r = report(&p);
        r.check = incomplete(if cost == 0 { "parse" } else { "render" });
        let f = r.facts.as_mut().unwrap();
        f.cost_complete = complete;
        f.usage.cost_microusd = cost;
        g = settle(&p, r);
    }
    assert_eq!(g.consumed().cost_microusd, 50000);
    assert!(!g.cost_complete());
    assert_eq!(g.phase(), Phase::Ready);
    let capped = goal_with_limits(Limits {
        total_cost_microusd: Some(50000),
        ..goal().definition().limits
    });
    let p = begin(&capped);
    let mut r = report(&p);
    r.facts.as_mut().unwrap().cost_complete = false;
    let blocked = settle(&p, r.clone());
    assert_eq!(blocked.pending().unwrap().known, r.facts);
    assert_eq!(blocked.rounds(), 0);
    let mut v = Verification {
        attempt: r.attempt,
        version: 1,
        quiescent: true,
        history_and_effects_verified: true,
        executed: true,
        facts: r.facts.unwrap(),
    };
    assert!(blocked.reconcile(blocked.key(), v).is_err());
    v.facts.cost_complete = true;
    v.facts.usage.cost_microusd = 51000;
    let saved = blocked.reconcile(blocked.key(), v).unwrap();
    assert_eq!(saved.consumed().cost_microusd, 51000);
    assert!(saved.start(saved.key(), 1, Caps::default()).is_err());
}

#[test]
fn progress_is_canonical_and_survives_restart() {
    let a = ("a".to_string(), "eq".to_string());
    let b = ("b".to_string(), "lt".to_string());
    assert_eq!(
        Failure::new(vec![a.clone(), b.clone()]),
        Failure::new(vec![b, a.clone()])
    );
    assert!(Failure::new(vec![a.clone(), a]).is_err());
    let mut g = goal();
    for (id, n) in [("x", 1), ("y", 1), ("y", 2), ("y", 3)] {
        let p = begin(&g);
        let mut r = report(&p);
        r.check = incomplete(id);
        g = settle(&p, r);
        assert_eq!(g.no_progress(), n);
        if n < 3 {
            g = g
                .start(g.key(), g.expected_version(), Caps::default())
                .unwrap();
        }
    }
    assert_eq!(g.phase(), Phase::Paused);
    assert_eq!(g.last().unwrap().reason, Reason::NoProgress);
    assert!(g.start(g.key(), 4, Caps::default()).is_err());
}

#[test]
fn invalid_limits_or_objectives_never_reserve() {
    let definition = goal().definition().clone();
    let limits = definition.limits;
    for bad in [
        Limits {
            rounds: 0,
            ..limits
        },
        Limits {
            no_progress: 0,
            ..limits
        },
        Limits {
            active_ms: 0,
            ..limits
        },
        Limits {
            total_cost_microusd: Some(0),
            ..limits
        },
    ] {
        assert_eq!(
            Goal::create(
                "s".into(),
                1,
                1,
                0,
                Definition {
                    limits: bad,
                    ..definition.clone()
                }
            ),
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        Goal::create(
            "s".into(),
            1,
            1,
            0,
            Definition {
                objective: "  ".into(),
                ..definition
            }
        ),
        Err(Error::Invalid)
    );
    let mut snap = goal().snapshot();
    snap.key.revision = u64::MAX;
    let g = Goal::from_snapshot(snap).unwrap();
    assert_eq!(g.begin(g.key(), 0, Caps::default()), Err(Error::Overflow));
}

#[test]
fn unresolved_attempt_preserves_only_attributable_evidence() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.commit = Commit::Confirmed {
        instance: 99,
        version: 1,
    };
    let foreign = settle(&p, r.clone());
    assert_eq!(foreign.pending().unwrap().known, None);
    r.commit = Commit::NotRequired;
    let contradictory = settle(&p, r.clone());
    assert_eq!(
        contradictory.pending().unwrap().known.unwrap().input,
        Input::Unknown
    );
    r.commit = Commit::Unconfirmed;
    r.facts.as_mut().unwrap().cost_complete = false;
    let blocked = settle(&p, r.clone());
    let mut later = r.facts.unwrap();
    later.cost_complete = true;
    later.usage.cost_microusd += 1;
    let updated = blocked
        .block(blocked.key(), r.attempt, Some(later))
        .unwrap();
    assert!(!updated.pending().unwrap().known.unwrap().cost_complete);
    assert!(updated.block(updated.key(), r.attempt, r.facts).is_err());
    assert_eq!(updated.consumed(), Usage::default());
}

#[test]
fn missing_next_step_and_exhausted_host_allowance_prevent_continuation() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.check = Check::Incomplete {
        failure: Failure::new(vec![("id".into(), "eq".into())]).unwrap(),
        has_next: false,
    };
    assert_eq!(
        p.decide(&r),
        Ok(Decision::Settle(Phase::Paused, Reason::NoStep))
    );
    r.check = incomplete("id");
    r.next_caps.tools = Some(0);
    let paused = settle(&p, r.clone());
    assert_eq!(paused.phase(), Phase::Paused);
    assert_eq!(
        paused.start(paused.key(), 1, r.next_caps),
        Err(Error::Exhausted)
    );
    let resumed = paused.start(paused.key(), 1, Caps::default()).unwrap();
    assert_eq!(resumed.consumed(), paused.consumed());
    assert_eq!(resumed.no_progress(), 1);
}

#[test]
fn contradictory_receipt_hold_never_poisons_pending_known_or_locks_reconcile() {
    let p = begin(&goal());

    // 1. Confirmed with non-advancing version <= p.version must NOT poison pending.known.
    let mut bad_ver = report(&p);
    bad_ver.commit = Commit::Confirmed {
        instance: 1,
        version: 0,
    };
    let held_ver = settle(&p, bad_ver);
    assert_eq!(held_ver.phase(), Phase::Blocked);
    assert_eq!(
        held_ver.pending().unwrap().known,
        None,
        "contradictory non-advancing Confirmed commit must leave known=None"
    );

    // 2. Run::NotExecuted combined with Committed input & non-zero usage must NOT poison
    //    pending.known, so truthful manual reconcile(executed=false, NotSubmitted) succeeds.
    let mut bad_not_exec = report(&p);
    bad_not_exec.run = Run::NotExecuted;
    bad_not_exec.commit = Commit::NotRequired;
    bad_not_exec.observed_version = 0;
    let held_ne = settle(&p, bad_not_exec);
    assert_eq!(held_ne.phase(), Phase::Blocked);
    assert_eq!(
        held_ne.pending().unwrap().known,
        None,
        "contradictory NotExecuted report with Committed/non-zero usage must leave known=None"
    );
    let reconciled = held_ne
        .reconcile(
            held_ne.key(),
            Verification {
                attempt: held_ne.pending().unwrap().attempt,
                version: 0,
                quiescent: true,
                history_and_effects_verified: true,
                executed: false,
                facts: Facts {
                    input: Input::NotSubmitted,
                    usage: Usage::default(),
                    cost_complete: true,
                },
            },
        )
        .expect("truthful non-execution reconcile must succeed after contradictory Hold");
    assert_eq!(reconciled.phase(), Phase::Paused);
    assert_eq!(reconciled.rounds(), 0);
}

#[test]
fn regressing_observed_version_holds_instead_of_settling_conflict() {
    let g = goal().start(goal().key(), 5, Caps::default()).unwrap();
    let p = begin(&g);
    let mut r = report(&p);
    r.commit = Commit::Confirmed {
        instance: 1,
        version: 6,
    };
    r.observed_version = 3;
    assert_eq!(p.decide(&r), Ok(Decision::Hold));
    let held = settle(&p, r.clone());
    assert_eq!(held.phase(), Phase::Blocked);
    assert!(
        held.pending().is_some(),
        "regressing observed_version must Hold pending instead of settling Conflict"
    );
    assert_eq!(held.pending().unwrap().known, None);
    let cancelled = stop(&p, Stop::Cancel);
    let held_cancel = settle(&cancelled, r);
    assert_eq!(held_cancel.phase(), Phase::Blocked);
    assert!(held_cancel.pending().is_some());
}

#[test]
fn lost_settlement_and_reconcile_replies_are_idempotent_and_reject_post_transition_stale_reports() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.check = incomplete("step1");
    let settled = settle(&p, r.clone());
    assert_eq!(settled.phase(), Phase::Ready);
    assert_eq!(
        settled.settle(p.key(), r.clone()),
        Ok(settled.clone()),
        "lost settle reply retried with original pre-settle key must be idempotent"
    );
    assert_eq!(
        settled.settle(settled.key(), r.clone()),
        Ok(settled.clone())
    );

    let paused = stop(&settled, Stop::Pause);
    assert_eq!(
        paused.settle(paused.key(), r.clone()),
        Err(Error::Conflict),
        "stale report must NEVER silently succeed after subsequent Pause advanced revision"
    );

    let p2 = begin(&goal());
    let blocked = p2
        .block(p2.key(), p2.pending().unwrap().attempt, None)
        .unwrap();
    let v = Verification {
        attempt: blocked.pending().unwrap().attempt,
        version: 1,
        quiescent: true,
        history_and_effects_verified: true,
        executed: true,
        facts: report(&p2).facts.unwrap(),
    };
    let rec = blocked.reconcile(blocked.key(), v).unwrap();
    assert!(
        rec.confirmed_reconcile(blocked.key(), &v).is_some(),
        "Receipt::Manual must be observable via confirmed_reconcile"
    );
    assert_eq!(
        rec.reconcile(blocked.key(), v),
        Ok(rec.clone()),
        "lost reconcile reply retried with pre-reconcile key must be idempotent"
    );
    let started_after_rec = rec.start(rec.key(), 1, Caps::default()).unwrap();
    assert_eq!(
        started_after_rec.reconcile(started_after_rec.key(), v),
        Err(Error::Conflict),
        "reconcile must reject stale replay after start() advanced revision"
    );
}

#[test]
fn halt_permission_or_workspace_invalidates_incomplete_check_evidence() {
    let p = begin(&goal());
    for halt in [Halt::Permission, Halt::Workspace] {
        let mut r = report(&p);
        r.halt = Some(halt);
        r.check = incomplete("untrusted_failure");
        let paused = settle(&p, r);
        assert_eq!(paused.phase(), Phase::Paused);
        assert_eq!(paused.last().unwrap().reason, Reason::Halt(halt));
        assert_eq!(
            paused.no_progress(),
            0,
            "Halt::{halt:?} must NOT increment no_progress from untrusted check output"
        );
        assert_eq!(
            paused.failure(),
            None,
            "Halt::{halt:?} must NOT persist untrusted failure digest"
        );
    }
}

#[test]
fn precheck_budget_exhaustion_and_host_cap_attribute_reason_limit_not_unverified() {
    let g = goal();
    let p = g
        .begin(
            g.key(),
            0,
            Caps {
                active_ms: Some(100),
                ..Caps::default()
            },
        )
        .unwrap();

    let mut r_false = report(&p);
    r_false.check = Check::Before {
        budget_available: false,
    };
    assert_eq!(
        p.decide(&r_false),
        Ok(Decision::Settle(Phase::Paused, Reason::Limit))
    );
    let paused = settle(&p, r_false);
    assert_eq!(paused.last().unwrap().reason, Reason::Limit);

    let mut r_host_cap = report(&p);
    r_host_cap.check = Check::Before {
        budget_available: true,
    };
    r_host_cap.facts.as_mut().unwrap().usage.active_ms = 100;
    assert_eq!(
        p.decide(&r_host_cap),
        Ok(Decision::Settle(Phase::Paused, Reason::Limit))
    );

    let mut snap = goal().snapshot();
    snap.consumed.cost_microusd = u64::MAX;
    let g_near_max = Goal::from_snapshot(snap).unwrap();
    let p_ov = begin(&g_near_max);
    let r_ov = report(&p_ov);
    assert_eq!(p_ov.decide(&r_ov), Err(Error::Overflow));

    let blocked = p
        .block(p.key(), p.pending().unwrap().attempt, None)
        .unwrap();
    assert_eq!(
        blocked.abandon(
            blocked.key(),
            p.pending().unwrap().attempt,
            0,
            true,
            "  ".into()
        ),
        Err(Error::Invalid)
    );
}

#[test]
fn snapshot_validation_rejects_corrupt_invariants_and_roundtrips_all_states() {
    // 1. Round-trip every valid GoalState cleanly through snapshot -> from_snapshot.
    let ready = goal();
    let inflight = begin(&ready);
    let blocked = inflight
        .block(inflight.key(), inflight.pending().unwrap().attempt, None)
        .unwrap();
    let abandoned = blocked
        .abandon(
            blocked.key(),
            blocked.pending().unwrap().attempt,
            0,
            true,
            "operator abandoned".into(),
        )
        .unwrap();
    let paused = stop(&ready, Stop::Pause);
    let cancelled = stop(&ready, Stop::Cancel);
    let completed = settle(&inflight, report(&inflight));
    let mut r_conflict = report(&inflight);
    r_conflict.observed_version = 9;
    let conflict = settle(&inflight, r_conflict);

    for valid in [
        &ready, &inflight, &blocked, &abandoned, &paused, &cancelled, &completed, &conflict,
    ] {
        let roundtripped = Goal::from_snapshot(valid.snapshot()).expect("valid snapshot roundtrip");
        assert_eq!(&roundtripped, valid);
    }

    // 2. Corrupt snapshots MUST fail closed with Error::Invalid.
    let mut bad_rev = ready.snapshot();
    bad_rev.key.revision = 0;
    assert_eq!(Goal::from_snapshot(bad_rev), Err(Error::Invalid));

    let mut bad_progress = ready.snapshot();
    bad_progress.no_progress = 1; // failure is None!
    assert_eq!(Goal::from_snapshot(bad_progress), Err(Error::Invalid));

    let mut bad_rounds = ready.snapshot();
    bad_rounds.rounds = 999; // > limits.rounds
    assert_eq!(Goal::from_snapshot(bad_rounds), Err(Error::Invalid));

    let mut bad_pending = inflight.snapshot();
    if let GoalState::InFlight {
        ref mut pending, ..
    } = bad_pending.state
    {
        pending.round = 99; // != rounds + 1
    }
    assert_eq!(Goal::from_snapshot(bad_pending), Err(Error::Invalid));

    let mut bad_pending_ver = inflight.snapshot();
    if let GoalState::InFlight {
        ref mut pending, ..
    } = bad_pending_ver.state
    {
        pending.version = 42; // != expected_version
    }
    assert_eq!(Goal::from_snapshot(bad_pending_ver), Err(Error::Invalid));

    let mut bad_abandoned = abandoned.snapshot();
    if let GoalState::Abandoned { ref mut reason, .. } = bad_abandoned.state {
        *reason = "   ".into();
    }
    assert_eq!(Goal::from_snapshot(bad_abandoned), Err(Error::Invalid));

    let mut bad_settled_rev = completed.snapshot();
    bad_settled_rev.key.revision = 1; // < last.settled_revision
    assert_eq!(Goal::from_snapshot(bad_settled_rev), Err(Error::Invalid));
}

#[path = "goal/recovery.rs"]
mod recovery;
