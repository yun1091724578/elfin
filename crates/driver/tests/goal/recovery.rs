use super::*;

#[test]
fn reservation_cannot_drop_or_expand_a_goal_cap() {
    let g = goal_with_limits(Limits {
        total_cost_microusd: Some(1),
        total_turns: Some(3),
        total_tools: Some(1),
        ..goal().definition().limits
    });
    let p = begin(&g);
    let caps = p.pending().unwrap().reserved;
    for bad in [
        Caps {
            cost_microusd: None,
            ..caps
        },
        Caps {
            active_ms: None,
            ..caps
        },
        Caps {
            turns: Some(4),
            ..caps
        },
        Caps {
            tools: Some(2),
            ..caps
        },
    ] {
        let mut s = p.snapshot();
        if let GoalState::InFlight {
            ref mut pending, ..
        } = s.state
        {
            pending.reserved = bad;
        }
        assert_eq!(Goal::from_snapshot(s), Err(Error::Invalid));
    }
    let mut r = report(&p);
    r.facts.as_mut().unwrap().cost_complete = false;
    assert_eq!(settle(&p, r).phase(), Phase::Blocked);
}

#[test]
fn receipt_prevents_input_rollback_even_after_restart() {
    let p = begin(&goal());
    let mut r = report(&p);
    r.check = incomplete("a");
    let g = settle(&p, r);
    for valid in [g.clone(), g.start(g.key(), 1, Caps::default()).unwrap()] {
        let mut s = valid.snapshot();
        s.initial_input_committed = false;
        assert_eq!(Goal::from_snapshot(s), Err(Error::Invalid));
    }
}

#[test]
fn terminal_receipt_cannot_be_reopened() {
    let p = begin(&goal());
    for g in [p.clone(), stop(&p, Stop::Cancel)] {
        let mut s = settle(&g, report(&g)).snapshot();
        s.state = GoalState::Ready;
        assert_eq!(Goal::from_snapshot(s.clone()), Err(Error::Invalid));
        s.key.revision += 1;
        assert_eq!(Goal::from_snapshot(s), Err(Error::Invalid));
    }
}

#[test]
fn manual_disposition_requires_consistent_journal_progress() {
    let g = goal();
    let p = begin(&g.start(g.key(), 5, Caps::default()).unwrap());
    let r = report(&p);
    let b = p.block(p.key(), r.attempt, None).unwrap();
    let v = Verification {
        attempt: r.attempt,
        version: 6,
        quiescent: true,
        history_and_effects_verified: true,
        executed: true,
        facts: r.facts.unwrap(),
    };
    for version in [4, 5] {
        assert!(b.reconcile(b.key(), Verification { version, ..v }).is_err());
    }
    assert!(b.reconcile(b.key(), v).is_ok());
    assert!(b
        .abandon(b.key(), r.attempt, 4, true, "unknown".into())
        .is_err());
    assert!(b
        .abandon(b.key(), r.attempt, 5, true, "unknown".into())
        .is_ok());
}

#[test]
fn synthetic_last_receipt_keeps_the_original_input_fact() {
    let first = begin(&goal());
    let ready = settle(
        &first,
        Report {
            check: incomplete("a"),
            ..report(&first)
        },
    );
    let second = begin(&ready);
    let next = settle(
        &second,
        Report {
            check: incomplete("b"),
            ..report(&second)
        },
    );
    let mut bad = next.snapshot();
    bad.initial_input_committed = false;
    assert_eq!(Goal::from_snapshot(bad), Err(Error::Invalid));
    assert_eq!(
        Goal::try_from(elfin_ir::goal::GoalRecord::try_from(&next).unwrap()).unwrap(),
        next
    );
}
