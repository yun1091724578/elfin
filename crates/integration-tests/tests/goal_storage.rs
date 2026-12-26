use corin::core::CancelToken;
use elfin_session::{JsonlSessionStore, SessionAppend, SessionPluginConfig};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static P2_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = P2_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corin_session_p2_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

use elfin_driver::domain::*;
use elfin_ir::{goal::*, CompactionCheckpoint, Message};
use std::fs;

const ID: &str = "protected";

fn setup() -> (TempDir, SessionPluginConfig, JsonlSessionStore, Goal) {
    let dir = TempDir::new("goal");
    let cfg =
        SessionPluginConfig::new(dir.path().to_string_lossy()).with_max_session_file_bytes(4096);
    let db = JsonlSessionStore::open(&cfg).unwrap();
    let v = db
        .append(
            ID,
            0,
            SessionAppend {
                messages: vec![Message::user_text("initial")],
                ..Default::default()
            },
        )
        .unwrap();
    let instance = db.load(ID).unwrap().unwrap().instance.unwrap();
    let g = Goal::create(
        ID.into(),
        instance,
        u128::MAX,
        v,
        Definition {
            objective: "goal".into(),
            checker: "check".into(),
            scope: "src".into(),
            limits: Limits {
                rounds: 4,
                active_ms: 10000,
                no_progress: 3,
                total_cost_microusd: None,
                total_tools: None,
                total_turns: None,
            },
        },
    )
    .unwrap();
    let saved = db
        .control()
        .goal_cas(cas(None, &g, Change::Create), &CancelToken::new())
        .unwrap();
    assert_eq!(Goal::try_from(saved).unwrap(), g);
    (dir, cfg, db, g)
}
fn cas(old: Option<&Goal>, next: &Goal, change: Change) -> GoalCas {
    GoalCas {
        expected: old.map(|g| GoalRecord::try_from(g).unwrap().key),
        change,
        next: GoalRecord::try_from(next).unwrap(),
    }
}
fn apply(db: &JsonlSessionStore, old: &Goal, next: Goal, change: Change) -> Goal {
    let saved = db
        .control()
        .goal_cas(cas(Some(old), &next, change), &CancelToken::new())
        .unwrap();
    assert_eq!(Goal::try_from(saved).unwrap(), next);
    next
}
fn begin(db: &JsonlSessionStore, g: &Goal) -> Goal {
    apply(
        db,
        g,
        g.begin(g.key(), g.expected_version(), Caps::default())
            .unwrap(),
        Change::Begin,
    )
}
fn current(db: &JsonlSessionStore) -> Goal {
    Goal::try_from(
        db.control()
            .goal_load(ID, &CancelToken::new())
            .unwrap()
            .goal
            .unwrap(),
    )
    .unwrap()
}
fn owner(p: &Goal) -> Owner {
    Owner {
        goal_id: p.key().goal_id.to_string(),
        session_id: ID.into(),
        instance: p.key().instance,
        attempt: p.pending().unwrap().attempt,
    }
}
fn write(p: &Goal, version: u64) -> ControlledAppend {
    ControlledAppend {
        owner: owner(p),
        expected_version: version,
        delta: SessionAppend {
            messages: vec![Message::user_text("delta")],
            ..Default::default()
        },
        unknown_calls: vec![],
    }
}
fn stop(g: &Goal, action: Stop) -> Goal {
    g.control(
        g.key(),
        Control {
            active: None,
            selected: None,
            action,
        },
    )
    .unwrap()
}
fn check_protected(db: &JsonlSessionStore) {
    let c = CancelToken::new();
    assert!(db.control().ordinary(ID, &c).is_err());
    assert!(db.reset(ID).is_err());
    assert!(db.delete(ID).is_err());
    assert!(db.repair(ID).is_err());

    assert!(!db.evict_idle(&Default::default()).unwrap());
}

#[test]
fn two_stores_one_begin_and_ordinary_writers_fenced_across_restart() {
    let (_dir, cfg, db, g) = setup();
    let second = JsonlSessionStore::open(&cfg).unwrap();
    let p = g.begin(g.key(), 1, Caps::default()).unwrap();
    let c = CancelToken::new();
    let request = cas(Some(&g), &p, Change::Begin);
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let attempt = |store: &JsonlSessionStore| {
            gate.wait();
            store.control().goal_cas(request.clone(), &c).is_ok()
        };
        let peer = &second;
        let other = s.spawn(move || attempt(peer));
        assert_ne!(attempt(&db), other.join().unwrap());
    });
    let reopened = JsonlSessionStore::open(&cfg).unwrap();
    check_protected(&reopened);
    assert!(reopened.fork(ID, "child", None).is_err());
    assert!(reopened.append(ID, 1, SessionAppend::default()).is_err());
    assert_eq!(current(&reopened), p);
    let mut wrong = write(&p, 1);
    wrong.owner.attempt += 1;
    assert!(db.controlled_append(wrong, &c).is_err());
    assert_eq!(db.controlled_append(write(&p, 1), &c).unwrap(), 2);
    assert!(db.controlled_append(write(&p, 1), &c).is_err());
    let pause = stop(&p, Stop::Pause);
    assert_eq!(second.controlled_append(write(&p, 2), &c).unwrap(), 3);
    let paused = apply(&db, &p, pause, Change::Stop(StopIntent::Pause));
    assert_eq!(current(&second), paused);
    assert_eq!(db.load(ID).unwrap().unwrap().version, 3);
    assert!(db.control().goal_cas(request, &c).is_err());
    let cancelled = apply(
        &db,
        &paused,
        stop(&paused, Stop::Cancel),
        Change::Stop(StopIntent::Cancel),
    );
    let blocked = apply(
        &db,
        &cancelled,
        cancelled
            .block(cancelled.key(), owner(&p).attempt, None)
            .unwrap(),
        Change::Block {
            attempt: owner(&p).attempt,
        },
    );
    let abandoned = apply(
        &db,
        &blocked,
        blocked
            .abandon(
                blocked.key(),
                owner(&p).attempt,
                3,
                true,
                "cannot verify".into(),
            )
            .unwrap(),
        Change::Abandon {
            attempt: owner(&p).attempt,
        },
    );
    assert_eq!(current(&second), abandoned);
    check_protected(&second);
    second.fork(ID, "child", None).unwrap();
    assert_eq!(
        second
            .load("child")
            .unwrap()
            .unwrap()
            .recovery
            .effects_tracked,
        Some(false)
    );
    assert_eq!(current(&second), abandoned);
}

#[test]
fn replacement_is_conditional_and_old_instance_cannot_attach() {
    let (_dir, _, db, g) = setup();
    let c = CancelToken::new();
    let before = fs::read(db.session_path(ID)).unwrap();
    let cancelled = apply(
        &db,
        &g,
        stop(&g, Stop::Cancel),
        Change::Stop(StopIntent::Cancel),
    );
    let replace = |id| {
        cancelled
            .replace(cancelled.key(), 1, id, g.definition().clone(), true)
            .unwrap()
    };
    let fresh = apply(&db, &cancelled, replace(11), Change::Replace);
    assert!(db
        .control()
        .goal_cas(cas(Some(&cancelled), &replace(12), Change::Replace), &c)
        .is_err());
    assert!(db
        .control()
        .goal_cas(
            cas(Some(&g), &cancelled, Change::Stop(StopIntent::Cancel)),
            &c
        )
        .is_err());
    assert_eq!(current(&db), fresh);
    assert_eq!(fs::read(db.session_path(ID)).unwrap(), before);
    db.reset(ID).unwrap();
    db.append(ID, 0, SessionAppend::default()).unwrap();
    assert!(db.control().goal_load(ID, &c).unwrap().goal.is_none());
    assert!(db
        .control()
        .goal_cas(cas(None, &g, Change::Create), &c)
        .is_err());
}

#[test]
fn corrupt_or_failed_goal_update_never_unprotects() {
    let (_dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let path = db.session_path(ID).with_extension("goal");
    let before = fs::read(&path).unwrap();
    let mut req = cas(
        Some(&p),
        &stop(&p, Stop::Pause),
        Change::Stop(StopIntent::Pause),
    );
    req.next.rounds += 1;
    assert!(db.control().goal_cas(req, &CancelToken::new()).is_err());
    assert_eq!(before, fs::read(&path).unwrap());
    fs::write(path, b"broken").unwrap();
    check_protected(&db);
    assert!(db.fork(ID, "child", None).is_err());
    assert!(db.control().goal_load(ID, &CancelToken::new()).is_err());
    assert!(db.append(ID, 1, SessionAppend::default()).is_err());
}

#[test]
fn torn_tail_requires_exact_confirmation_and_retains_pending() {
    let (_dir, cfg, db, g) = setup();
    let p = begin(&db, &g);
    let c = CancelToken::new();
    let path = db.session_path(ID);
    let good = fs::read(&path).unwrap();
    let torn = [&good[..], b"{\"kind\":\"append\",\"text\":\"\xe4\xb8"].concat();
    fs::write(&path, &torn).unwrap();
    let ctl = db.control();
    assert!(ctl.goal_load(ID, &c).is_err());
    let proof = ctl.diagnose_tail(ID, &c).unwrap();
    assert_eq!(proof.prefix_bytes, good.len() as u64);
    for bad in [
        vec![],
        b"bad\n{".to_vec(),
        [&good[..], b"{}"].concat(),
        [&good[..], b"{junk}\n"].concat(),
        [&good[..], b"x\n{"].concat(),
    ] {
        fs::write(&path, &bad).unwrap();
        assert!(ctl.diagnose_tail(ID, &c).is_err());
        assert_eq!(fs::read(&path).unwrap(), bad);
    }
    fs::write(&path, [&good[..], b"{\"kind\":"].concat()).unwrap();
    assert!(ctl.repair_tail(&proof, &c).is_err());
    fs::write(&path, &torn).unwrap();
    let digest = proof
        .digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let backup = db.data_dir().join(format!("torn-{digest}.bak"));
    fs::write(&backup, b"unrelated").unwrap();
    assert!(ctl.repair_tail(&proof, &c).is_err());
    assert_eq!(fs::read(&path).unwrap(), torn);
    fs::remove_file(&backup).unwrap();
    assert_eq!(ctl.repair_tail(&proof, &c).unwrap(), 1);
    assert_eq!(fs::read(backup).unwrap(), torn);
    assert_eq!(fs::read(path).unwrap(), good);
    assert!(ctl.repair_tail(&proof, &c).is_err());
    assert_eq!(current(&JsonlSessionStore::open(&cfg).unwrap()), p);
}

fn checkpoint(covered_until: usize) -> CompactionCheckpoint {
    CompactionCheckpoint {
        covered_until,
        pruned_until: covered_until,
        summary: "compact".into(),
        created_at_ms: 42,
        folded_min_bytes: None,
        preserved_skills_frozen: None,
    }
}
fn mark(p: &Goal, version: u64, call: &str) -> ControlledAppend {
    let mut req = write(p, version);
    req.delta.messages = vec![Message::tool_result_text(call, "edit", "unverified", true)];
    req.unknown_calls.push(call.into());
    req
}
fn confirmation(p: &Goal, version: u64, call: &str) -> ConfirmEffect {
    let o = owner(p);
    ConfirmEffect {
        target: ControlledRead {
            goal_id: Some(o.goal_id.clone()),
            session_id: ID.into(),
            instance: o.instance,
            version,
            attempt: Some(o.attempt),
        },
        id: EffectId {
            source_instance: o.instance,
            origin: ExecutionOrigin::Attempt(o.attempt),
            tool_call_id: call.into(),
        },
        evidence: "operator-check-1".into(),
    }
}

#[test]
fn vacuum_and_confirmation_keep_provenance_and_pending() {
    let (_dir, cfg, db, g) = setup();
    let c = CancelToken::new();
    let p = begin(&db, &g);
    let mut first = mark(&p, 1, "a");
    first
        .delta
        .messages
        .push(Message::user_text("x".repeat(1880)));
    assert_eq!(db.controlled_append(first, &c).unwrap(), 2);
    assert!(db.controlled_append(mark(&p, 2, "a"), &c).is_err());
    let mut next = mark(&p, 2, "b");
    next.delta
        .messages
        .push(Message::user_text("y".repeat(1200)));
    next.delta.set_compaction = Some(Some(checkpoint(3)));
    // Index 3 would leave a tool result at the head of the retained history.
    let split = next.clone();
    next.delta.set_compaction = Some(Some(checkpoint(4)));
    let mut bad = next.clone();
    bad.delta
        .messages
        .push(Message::user_text("z".repeat(8192)));
    let path = db.session_path(ID);
    let bytes = fs::read(&path).unwrap();
    assert!(db.controlled_append(split, &c).is_err());
    assert!(db.controlled_append(bad, &c).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(db.controlled_append(next, &c).unwrap(), 3);
    assert!(fs::read_to_string(&path)
        .unwrap()
        .contains(r#""kind":"snapshot""#));
    let req = confirmation(&p, 3, "a");
    assert_eq!(db.confirm_effect(req.clone(), &c).unwrap(), 4);
    let reopened = JsonlSessionStore::open(&cfg).unwrap();
    assert_eq!(reopened.confirm_effect(req.clone(), &c).unwrap(), 4);
    let mut altered = req.clone();
    altered.evidence.push('x');
    assert!(db.confirm_effect(altered, &c).is_err());
    assert!(db.confirm_effect(confirmation(&p, 3, "b"), &c).is_err());
    let r = db.load(ID).unwrap().unwrap();
    assert_eq!(r.recovery.effects.len(), 2);
    assert_eq!(r.recovery.effects[0].evidence, Some(req.evidence));
    assert_eq!(r.recovery.effects[1].evidence, None);
    assert_eq!(current(&reopened), p);
    let attempt = owner(&p).attempt;
    let b = apply(
        &db,
        &p,
        p.block(p.key(), attempt, None).unwrap(),
        Change::Block { attempt },
    );
    let v = Verification {
        attempt,
        version: 4,
        quiescent: true,
        history_and_effects_verified: true,
        executed: true,
        facts: Facts {
            input: Input::Committed,
            usage: Usage::default(),
            cost_complete: true,
        },
    };
    let proposal = b.reconcile(b.key(), v).unwrap();
    assert!(db
        .control()
        .goal_cas(cas(Some(&b), &proposal, Change::Reconcile { attempt }), &c)
        .is_err());
    assert_eq!(db.confirm_effect(confirmation(&p, 4, "b"), &c).unwrap(), 5);
    let paused = apply(
        &db,
        &b,
        b.reconcile(b.key(), Verification { version: 5, ..v })
            .unwrap(),
        Change::Reconcile { attempt },
    );
    db.append(
        ID,
        5,
        SessionAppend {
            set_recovery: Some(Default::default()),
            ..Default::default()
        },
    )
    .unwrap();
    let full = db.load(ID).unwrap().unwrap();
    assert!(full.recovery.effects.iter().all(|e| e.evidence.is_some()));
    for (target, limit) in [("fork", None), ("prefix", Some(0))] {
        db.fork(ID, target, limit).unwrap();
        let fork = db.load(target).unwrap().unwrap();
        assert_ne!(fork.instance, full.instance);
        assert_eq!(fork.recovery.effects, full.recovery.effects);
        assert!(db.control().goal_load(target, &c).unwrap().goal.is_none());
    }
    assert_eq!(current(&db), paused);

    // A restarted process can reuse a provider call ID. Evidence must not follow it.
    let db = JsonlSessionStore::open(&cfg).unwrap();
    let ready = apply(
        &db,
        &paused,
        paused.start(paused.key(), 6, Caps::default()).unwrap(),
        Change::Start,
    );
    let second = begin(&db, &ready);
    assert_ne!(owner(&second).attempt, attempt);
    assert_eq!(db.controlled_append(mark(&second, 6, "a"), &c).unwrap(), 7);
    assert!(db.confirm_effect(confirmation(&p, 7, "a"), &c).is_err());
    let mut old = confirmation(&p, 7, "a");
    old.target.attempt = Some(owner(&second).attempt);
    assert_eq!(db.confirm_effect(old, &c).unwrap(), 7);
    let effects = db.load(ID).unwrap().unwrap().recovery.effects;
    assert_eq!(effects.len(), 3);
    assert!(effects[2].evidence.is_none());
    let mut new = confirmation(&second, 7, "a");
    new.evidence = "operator-check-2".into();
    assert_eq!(db.confirm_effect(new, &c).unwrap(), 8);
}

use corin::core::{App, BoxFuture, Config, Ctx, Plugin};
use elfin_contracts::{EngineContractClient, SessionControlClient};
use elfin_ir::{RunRequest, SessionLoadRequest, SessionRequest};
use serde_json::json;
use std::sync::{Arc, OnceLock};

struct Caller(&'static str, Arc<OnceLock<Ctx>>);
impl Plugin for Caller {
    fn name(&self) -> &str {
        self.0
    }
    fn inject(&self) -> corin::core::Inject {
        corin::core::Inject::of(&[SERVICE_KEY])
    }
    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
        let _ = self.1.set(ctx);
        Box::pin(async { Ok(()) })
    }
}
async fn caller(app: &App, name: &'static str) -> SessionControlClient {
    let slot = Arc::new(OnceLock::new());
    app.plugin(Arc::new(Caller(name, slot.clone())), Config::Null)
        .await
        .unwrap();
    SessionControlClient::new(slot.get().unwrap())
}

#[tokio::test]
async fn real_corin_identities_restrict_goal_and_effect_methods() {
    for with_rbac in [false, true] {
        let (dir, _, db, g) = setup();
        let app = App::new();
        if with_rbac {
            elfin_host::install_default_rbac(&app);
        }
        app.plugin(
            Arc::new(elfin_session::SessionPlugin::new()),
            json!({"data_dir":dir.path()}),
        )
        .await
        .unwrap();
        let driver = caller(&app, "elfin-driver").await;
        let engine = caller(&app, "elfin-engine").await;
        let load = || SessionLoadRequest {
            session_id: ID.into(),
        };
        let read = driver.goal_load(load()).await.unwrap();
        assert_eq!(Goal::try_from(read.goal.unwrap()).unwrap(), g);
        let p = g.begin(g.key(), 1, Caps::default()).unwrap();
        driver
            .goal_cas(cas(Some(&g), &p, Change::Begin))
            .await
            .unwrap();
        let mut req = confirmation(&p, 1, "a");
        engine.controlled_read(req.target.clone()).await.unwrap();
        engine.controlled_append(mark(&p, 1, "a")).await.unwrap();
        req.target.version = 2;
        assert!(engine.goal_load(load()).await.is_err());
        assert!(driver.confirm_effect(req.clone()).await.is_err());
        for name in ["elfin-cli", "elfin-eval", "elfin-tools"] {
            let other = caller(&app, name).await;
            assert!(other.goal_load(load()).await.is_err());
            assert!(other.confirm_effect(req.clone()).await.is_err());
            assert!(other.controlled_read(req.target.clone()).await.is_err());
        }
        assert_eq!(db.load(ID).unwrap().unwrap().version, 2);
        assert_eq!(engine.confirm_effect(req.clone()).await.unwrap().version, 3);
        assert_eq!(engine.confirm_effect(req).await.unwrap().version, 3);
        app.close().await;
    }
}

#[tokio::test]
async fn ordinary_engine_without_driver_cannot_run_or_release_a_protected_session() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let app = App::new();
    elfin_host::install_default_rbac(&app);
    app.plugin(
        Arc::new(elfin_session::SessionPlugin::new()),
        json!({"data_dir":dir.path()}),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(elfin_provider::ProviderPlugin::with_transport(Arc::new(elfin_provider::TapeReplayTransport::new(vec![])))),
 json!({"providers":{"oai":{"api":"openai-completions","base_url":"http://mock.local/v1"}},"models":{"m":{"id":"test","provider":"oai"}},"default_model":"m"})).await.unwrap();
    app.plugin(
        Arc::new(elfin_engine::EnginePlugin::new()),
        json!({"require_session_service":true}),
    )
    .await
    .unwrap();
    let engine = EngineContractClient::new(&app.root);
    let req = || SessionRequest {
        session_id: ID.into(),
    };
    for error in [
        engine
            .run(RunRequest::user_text(ID, "go"))
            .await
            .unwrap_err(),
        engine.reset_session(req()).await.unwrap_err(),
        engine.compact_session(req()).await.unwrap_err(),
        engine
            .delete_session(elfin_ir::SessionDeleteRequest {
                session_id: ID.into(),
            })
            .await
            .unwrap_err(),
    ] {
        let payload = corin::core::to_error_payload(error.as_ref());
        assert_eq!(payload.code, "session.busy", "{payload:?}");
    }
    assert_eq!(current(&db), p);
    app.close().await;
}

#[test]
fn ordinary_unknown_results_survive_prefix_fork_and_cannot_be_cleared_by_text() {
    let (_dir, cfg, db, g) = setup();
    let c = CancelToken::new();
    let mut result = Message::tool_result_text("same", "edit", "success", false);
    if let Message::ToolResult(t) = &mut result {
        t.error_kind = Some(elfin_ir::ToolErrorKind::OutcomeUnknown);
    }
    for version in [1, 2] {
        db.append(
            ID,
            version,
            SessionAppend {
                messages: vec![result.clone()],
                ..Default::default()
            },
        )
        .unwrap();
    }
    let db = JsonlSessionStore::open(&cfg).unwrap();
    let record = db.load(ID).unwrap().unwrap();
    let effects = &record.recovery.effects;
    assert_eq!(effects.len(), 2);
    assert_ne!(effects[0].id, effects[1].id);
    let check = |id: &str, version, instance| ConfirmEffect {
        target: ControlledRead {
            goal_id: None,
            session_id: id.into(),
            instance,
            version,
            attempt: None,
        },
        id: effects[0].id.clone(),
        evidence: "workspace-proof".into(),
    };
    let mut wrong = check(ID, 3, g.key().instance);
    wrong.id.source_instance ^= 1;
    assert!(db.confirm_effect(wrong, &c).is_err());
    let restart = g.start(g.key(), 3, Caps::default()).unwrap();
    assert!(db
        .control()
        .goal_cas(cas(Some(&g), &restart, Change::Start), &c)
        .is_err());
    db.fork(ID, "truncated", Some(0)).unwrap();
    let fork = db.load("truncated").unwrap().unwrap();
    assert_eq!(&fork.recovery.effects, effects);
    let instance = fork.instance.unwrap();
    let child = Goal::create(
        "truncated".into(),
        instance,
        22,
        fork.version,
        g.definition().clone(),
    )
    .unwrap();
    db.control()
        .goal_cas(cas(None, &child, Change::Create), &c)
        .unwrap();
    let p = child
        .begin(child.key(), fork.version, Caps::default())
        .unwrap();
    assert!(db
        .control()
        .goal_cas(cas(Some(&child), &p, Change::Begin), &c)
        .is_err());
    db.confirm_effect(check("truncated", fork.version, instance), &c)
        .unwrap();
    let after = db.load("truncated").unwrap().unwrap();
    assert!(after.recovery.effects[0].evidence.is_some());
    assert!(after.recovery.effects[1].evidence.is_none());
    assert!(db.load(ID).unwrap().unwrap().recovery.effects[0]
        .evidence
        .is_none());
}

fn report(p: &Goal, observed_version: u64) -> Report {
    Report {
        attempt: owner(p).attempt,
        observed_version,
        commit: Commit::Confirmed {
            instance: p.key().instance,
            version: p.expected_version() + 1,
        },
        run: Run::Completed,
        facts: Some(Facts {
            input: Input::Committed,
            usage: Usage {
                active_ms: 40,
                turns: 2,
                tools: 0,
                cost_microusd: 1000,
            },
            cost_complete: true,
        }),
        halt: None,
        check: Check::Satisfied,
        next_caps: Caps::default(),
    }
}
#[test]
fn settle_is_bound_to_receipt_and_lost_reply_is_read_only() {
    for conflict in [false, true] {
        let (_dir, cfg, db, g) = setup();
        let c = CancelToken::new();
        let p = begin(&db, &g);
        let attempt = owner(&p).attempt;
        let expected = p.settle(p.key(), report(&p, 2)).unwrap();
        assert!(db
            .control()
            .goal_cas(cas(Some(&p), &expected, Change::Settle { attempt }), &c)
            .is_err());
        db.controlled_append(write(&p, 1), &c).unwrap();
        if conflict {
            db.controlled_append(write(&p, 2), &c).unwrap();
            assert!(db
                .control()
                .goal_cas(cas(Some(&p), &expected, Change::Settle { attempt }), &c)
                .is_err());
        }
        let version = if conflict { 3 } else { 2 };
        let r = report(&p, version);
        let next = p.settle(p.key(), r.clone()).unwrap();
        let change = if conflict {
            Change::Conflict {
                attempt,
                observed_version: version,
            }
        } else {
            Change::Settle { attempt }
        };
        apply(&db, &p, next.clone(), change);
        let db = JsonlSessionStore::open(&cfg).unwrap();
        let reloaded = current(&db);
        assert!(reloaded.confirmed(p.key(), &r).is_some());
        assert_eq!(reloaded.consumed().turns, 2);
        assert_eq!(reloaded.expected_version(), if conflict { 1 } else { 2 });
        assert!(db
            .control()
            .goal_cas(cas(Some(&p), &next, change), &c)
            .is_err());
        assert_eq!(current(&db), next);
    }
}

#[test]
fn legacy_results_and_stale_instance_cannot_be_admitted() {
    let (_dir, _, db, g) = setup();
    let c = CancelToken::new();
    let path = db.session_path(ID);
    let mut bytes = fs::read(&path).unwrap();
    let result = Message::tool_result_text("old", "shell", "looks fine", false);
    let mut line = serde_json::to_vec(&json!({
        "v": 1, "kind": "append", "version": 2, "messages": [result]
    }))
    .unwrap();
    line.push(b'\n');
    bytes.extend(line);
    fs::write(&path, &bytes).unwrap();
    let next = g.start(g.key(), 2, Caps::default()).unwrap();
    assert!(db
        .control()
        .goal_cas(cas(Some(&g), &next, Change::Start), &c)
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let other = String::from_utf8(bytes).unwrap().replacen(
        &g.key().instance.to_string(),
        &(g.key().instance ^ 1).to_string(),
        1,
    );
    fs::write(&path, other).unwrap();
    assert!(db.control().goal_load(ID, &c).is_err());
    assert!(db
        .control()
        .goal_cas(
            cas(
                Some(&g),
                &stop(&g, Stop::Pause),
                Change::Stop(StopIntent::Pause)
            ),
            &c
        )
        .is_err());
}

#[cfg(windows)]
#[test]
fn denied_atomic_replacement_preserves_both_files_and_reservation() {
    use std::os::windows::fs::OpenOptionsExt;
    // Allow reading and writing, but deny FILE_SHARE_DELETE required by rename.
    let pin = |path: &Path| {
        fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(path)
            .unwrap()
    };
    let (_dir, cfg, db, g) = setup();
    let c = CancelToken::new();
    let p = begin(&db, &g);
    let journal = db.session_path(ID);
    let goal = journal.with_extension("goal");
    let original = fs::read(&goal).unwrap();
    let guard = pin(&goal);
    let pause = cas(
        Some(&p),
        &stop(&p, Stop::Pause),
        Change::Stop(StopIntent::Pause),
    );
    assert!(db.control().goal_cas(pause.clone(), &c).is_err());
    drop(guard);
    assert_eq!(fs::read(&goal).unwrap(), original);

    let mut first = mark(&p, 1, "a");
    first
        .delta
        .messages
        .push(Message::user_text("x".repeat(1880)));
    db.controlled_append(first, &c).unwrap();
    let before = fs::read(&journal).unwrap();
    let mut next = mark(&p, 2, "b");
    next.delta
        .messages
        .push(Message::user_text("y".repeat(1200)));
    next.delta.set_compaction = Some(Some(checkpoint(4)));
    let guard = pin(&journal);
    assert!(db.controlled_append(next.clone(), &c).is_err());
    drop(guard);
    assert_eq!(fs::read(&journal).unwrap(), before);
    let reopened = JsonlSessionStore::open(&cfg).unwrap();
    assert_eq!(current(&reopened), p);
    assert_eq!(
        reopened.load(ID).unwrap().unwrap().recovery.effects.len(),
        1
    );
    assert_eq!(reopened.controlled_append(next, &c).unwrap(), 3);
    reopened.control().goal_cas(pause, &c).unwrap();
}

#[test]
fn legacy_vacuum_cannot_prove_a_missing_prefix_was_clean() {
    let (_dir, _, db, g) = setup();
    let c = CancelToken::new();
    let path = db.session_path(ID);
    let original = fs::read_to_string(&path).unwrap();
    let header = original.lines().next().unwrap();
    let snapshot = json!({
        "kind": "snapshot", "v": 1, "version": 2, "dropped_prefix_messages": 1,
        "compaction": checkpoint(1), "messages": [Message::user_text("visible")]
    });
    fs::write(&path, format!("{header}\n{snapshot}\n")).unwrap();
    assert_eq!(db.control().goal_load(ID, &c).unwrap().version, 2);
    let next = g.start(g.key(), 2, Caps::default()).unwrap();
    assert!(db
        .control()
        .goal_cas(cas(Some(&g), &next, Change::Start), &c)
        .is_err());
    db.fork(ID, "copy", None).unwrap();
    assert_eq!(
        db.load("copy").unwrap().unwrap().recovery.effects_tracked,
        Some(false)
    );
}

#[path = "goal_storage/review.rs"]
mod review;

#[path = "goal_storage/controlled.rs"]
mod controlled;

#[path = "goal_storage/drive.rs"]
mod drive;
