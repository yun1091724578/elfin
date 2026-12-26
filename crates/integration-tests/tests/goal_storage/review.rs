use super::*;

#[test]
fn failed_noncommit_cannot_be_relabelled_completed() {
    let (_dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let mut r = report(&p, 1);
    r.run = Run::Failed;
    r.commit = Commit::NotRequired;
    r.facts.as_mut().unwrap().input = Input::NotSubmitted;
    let next = p.settle(p.key(), r).unwrap();
    let mut req = cas(
        Some(&p),
        &next,
        Change::Settle {
            attempt: owner(&p).attempt,
        },
    );
    req.next.state = StoredState::Completed;
    req.next.last.as_mut().unwrap().phase = "Completed".into();
    let restored = Goal::try_from(req.next.clone());
    assert!(db.control().goal_cas(req, &CancelToken::new()).is_err());
    assert!(restored.is_err());
    assert_eq!(current(&db), p);
}

#[test]
fn repeated_block_preserves_confirmed_input_and_metering_after_restart() {
    let (_dir, cfg, db, g) = setup();
    let p = begin(&db, &g);
    db.controlled_append(write(&p, 1), &CancelToken::new())
        .unwrap();
    let attempt = owner(&p).attempt;
    let mut facts = report(&p, 2).facts.unwrap();
    facts.cost_complete = false;
    let b = apply(
        &db,
        &p,
        p.block(p.key(), attempt, Some(facts)).unwrap(),
        Change::Block { attempt },
    );
    drop(db);
    let db = JsonlSessionStore::open(&cfg).unwrap();
    let b = apply(
        &db,
        &b,
        stop(&b, Stop::Cancel),
        Change::Stop(StopIntent::Cancel),
    );
    for field in ["input", "usage", "cost_complete"] {
        let mut req = cas(
            Some(&b),
            &b.block(b.key(), attempt, None).unwrap(),
            Change::Block { attempt },
        );
        let StoredState::Blocked { pending, .. } = &mut req.next.state else {
            panic!()
        };
        let mut known = serde_json::to_value(&pending.known).unwrap();
        match field {
            "input" => known["input"] = json!("NotSubmitted"),
            "usage" => known["usage"]["cost_microusd"] = json!(0),
            _ => known["cost_complete"] = json!(true),
        }
        pending.known = serde_json::from_value(known).unwrap();
        assert!(
            db.control().goal_cas(req, &CancelToken::new()).is_err(),
            "{field}"
        );
        assert_eq!(current(&db), b);
    }
}

fn finish(db: &JsonlSessionStore, p: &Goal, check: Check) -> Goal {
    db.controlled_append(write(p, 1), &CancelToken::new())
        .unwrap();
    let mut r = report(p, 2);
    r.check = check;
    apply(
        db,
        p,
        p.settle(p.key(), r).unwrap(),
        Change::Settle {
            attempt: owner(p).attempt,
        },
    )
}

#[test]
fn stale_writer_cannot_follow_a_recreated_session() {
    let (_d, _, db, g) = setup();
    let c = CancelToken::new();
    let p = begin(&db, &g);
    let old = write(&p, 1);
    finish(&db, &p, Check::Satisfied);
    db.reset(ID).unwrap();
    let delta = SessionAppend {
        instance: Some(g.key().instance),
        messages: vec![Message::user_text("different")],
        ..Default::default()
    };
    if db.append(ID, 0, delta).is_err() {
        db.append(ID, 0, SessionAppend::default()).unwrap();
    }
    let instance = db.load(ID).unwrap().unwrap().instance.unwrap();
    let fresh = Goal::create(ID.into(), instance, 77, 1, g.definition().clone()).unwrap();
    db.control()
        .goal_cas(cas(None, &fresh, Change::Create), &c)
        .unwrap();
    let new = begin(&db, &fresh);
    assert!(db.controlled_append(old, &c).is_err());
    assert_ne!(instance, g.key().instance);
    assert_eq!(current(&db), new);
}

#[test]
fn a_false_commit_cannot_unlock_pending() {
    let (_d, _, db, g) = setup();
    let c = CancelToken::new();
    let p = begin(&db, &g);
    let n = p.settle(p.key(), report(&p, 2)).unwrap();
    let mut req = cas(
        Some(&p),
        &n,
        Change::Settle {
            attempt: owner(&p).attempt,
        },
    );
    req.next.expected_version = 1;
    let last = req.next.last.as_mut().unwrap();
    last.version = 1;
    let StoredReceipt::Automatic {
        observed_version, ..
    } = &mut last.receipt
    else {
        panic!()
    };
    *observed_version = 1;
    assert!(db.control().goal_cas(req.clone(), &c).is_err());
    assert!(Goal::try_from(req.next).is_err());
    assert_eq!(current(&db), p);
    check_protected(&db);
}

#[test]
fn executed_round_cannot_be_erased() {
    let (_d, _, db, g) = setup();
    let c = CancelToken::new();
    let p = begin(&db, &g);
    db.controlled_append(write(&p, 1), &c).unwrap();
    let mut r = report(&p, 2);
    r.check = Check::Unknown;
    let n = p.settle(p.key(), r).unwrap();
    let mut req = cas(
        Some(&p),
        &n,
        Change::Settle {
            attempt: owner(&p).attempt,
        },
    );
    req.next.rounds = 0;
    assert!(db.control().goal_cas(req.clone(), &c).is_err());
    assert!(Goal::try_from(req.next).is_err());
    assert_eq!(current(&db), p);
}

pub(super) fn missing_result() -> Message {
    use elfin_ir::{Api, AssistantMessage, ContentBlock, StopReason};
    Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: "x".into(),
            name: "write".into(),
            arguments: json!({}),
            raw_arguments: "{}".into(),
            parse_error: None,
            incomplete: false,
        }],
        api: Api::OpenAiCompletions,
        provider: "oai".into(),
        model: "m".into(),
        usage: Default::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 1,
    })
}

#[test]
fn prefix_fork_does_not_erase_a_missing_result() {
    let (_d, _, db, g) = setup();
    let c = CancelToken::new();
    db.append(
        ID,
        1,
        SessionAppend {
            messages: vec![missing_result()],
            ..Default::default()
        },
    )
    .unwrap();
    db.fork(ID, "child", Some(1)).unwrap();
    let fork = db.load("child").unwrap().unwrap();
    let child = Goal::create(
        "child".into(),
        fork.instance.unwrap(),
        78,
        1,
        g.definition().clone(),
    )
    .unwrap();
    db.control()
        .goal_cas(cas(None, &child, Change::Create), &c)
        .unwrap();
    let p = child.begin(child.key(), 1, Caps::default()).unwrap();
    assert!(db
        .control()
        .goal_cas(cas(Some(&child), &p, Change::Begin), &c)
        .is_err());
    assert_eq!(fork.recovery.effects_tracked, Some(false));
}

#[test]
fn vacuum_cannot_certify_a_missing_result() {
    let (_d, _, db, _) = setup();
    db.append(
        ID,
        1,
        SessionAppend {
            messages: vec![Message::user_text("a".repeat(2000)), missing_result()],
            ..Default::default()
        },
    )
    .unwrap();
    db.append(
        ID,
        2,
        SessionAppend {
            messages: vec![Message::user_text("b".repeat(1800))],
            set_compaction: Some(Some(checkpoint(3))),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        db.load(ID).unwrap().unwrap().recovery.effects_tracked,
        Some(false)
    );
}

#[test]
fn rollback_cannot_rebase_an_already_committed_input() {
    let (_d, cfg, db, g) = setup();
    let path = db.session_path(ID);
    let v1 = fs::read(&path).unwrap();
    let p = begin(&db, &g);
    let old = finish(&db, &p, Check::Unknown);
    drop(db);
    fs::write(&path, v1).unwrap();
    let db = JsonlSessionStore::open(&cfg).unwrap();
    let mut req = cas(
        Some(&old),
        &old.start(old.key(), 2, Caps::default()).unwrap(),
        Change::Start,
    );
    req.next.expected_version = 1;
    assert!(db.control().goal_cas(req, &CancelToken::new()).is_err());
    assert!(old.start(old.key(), 1, Caps::default()).is_err());
}

#[test]
fn complete_record_without_newline_is_preserved() {
    let (_d, _, db, g) = setup();
    let c = CancelToken::new();
    let p = begin(&db, &g);
    db.controlled_append(write(&p, 1), &c).unwrap();
    let path = db.session_path(ID);
    let good = fs::read(&path).unwrap();
    let short = &good[..good.len() - 1];
    fs::write(&path, short).unwrap();
    let ctl = db.control();
    let proof = ctl.diagnose_tail(ID, &c).unwrap();
    assert_eq!(proof.discarded_bytes, 0);
    assert_eq!(fs::read(&path).unwrap(), short);
    assert_eq!(ctl.repair_tail(&proof, &c).unwrap(), 2);
    assert_eq!(fs::read(&path).unwrap(), good);
    assert_eq!(current(&db), p);
    assert!(ctl.repair_tail(&proof, &c).is_err());
}

#[test]
fn admission_distinguishes_cancel_from_stale_identity_and_version() {
    use AdmissionRefusal::*;
    let (_d, _, db, g) = setup();
    let p = begin(&db, &g);
    let c = CancelToken::new();
    let target = confirmation(&p, 1, "call").target;
    let check = |req, reason| {
        assert!(
            matches!(db.control().controlled_read(&req,&c).unwrap(),Admission::Refused(r) if r==reason)
        );
    };
    check(
        ControlledRead {
            goal_id: Some("old".into()),
            ..target.clone()
        },
        GoalChanged,
    );
    check(
        ControlledRead {
            instance: target.instance ^ 1,
            ..target.clone()
        },
        InstanceChanged,
    );
    check(
        ControlledRead {
            attempt: Some(42),
            ..target.clone()
        },
        StaleAttempt,
    );
    check(
        ControlledRead {
            version: 2,
            ..target.clone()
        },
        VersionConflict,
    );
    apply(
        &db,
        &p,
        stop(&p, Stop::Cancel),
        Change::Stop(StopIntent::Cancel),
    );
    check(target, CancelledBeforeStart);
}
