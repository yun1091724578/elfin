//! Controlled transport faults against the actual Driver and JSONL CAS.
use super::*;
use corin::core::{
    CallContext, CallInterceptor, CallInvocation, ErrorPayload, InterceptDecision, TypedStreamSink,
};
use elfin_contracts::EngineControl;
use elfin_ir::{
    AgentEvent, AgentEventEnvelope, CancelOutcome, RunResult, RunStatus, SessionAppendResponse,
    StopReason,
};

#[derive(Clone, Copy)]
enum Fault {
    Stall,
    Duplicate,
    AfterError,
    Flood,
    FloodStall,
    Missing,
    Normal,
    WrongOwner,
    Trailing,
    Contradiction,
    FailedMismatch,
    BudgetMismatch,
    UnexpectedError,
    Unconsumed,
    SavedTail,
    SavedFlood,
    NotifyFull,
    NoClose,
}
struct Frames {
    fault: Fault,
    runs: AtomicU64,
    cancels: AtomicU64,
    cancelled: Notify,
}
fn frame(seq: u64, event: AgentEvent) -> Box<AgentEventEnvelope> {
    Box::new(AgentEventEnvelope {
        v: 1,
        seq,
        ts_ms: 1,
        session_id: ID.into(),
        run_id: "r".into(),
        event,
    })
}

#[corin::service_impl]
impl EngineControl for Frames {
    async fn check_history(
        &self,
        _ctx: CallContext,
        q: ControlledRead,
    ) -> Result<HistoryCheck, ErrorPayload> {
        Ok(HistoryCheck::Checked {
            version: q.version,
            instance: q.instance,
            paired: true,
            effects_verified: true,
        })
    }
    async fn confirm_effect(
        &self,
        _ctx: CallContext,
        _q: ConfirmEffect,
    ) -> Result<SessionAppendResponse, ErrorPayload> {
        unreachable!()
    }
    async fn cancel_attempt(
        &self,
        _ctx: CallContext,
        _q: Owner,
    ) -> Result<CancelOutcome, ErrorPayload> {
        self.cancels.fetch_add(1, Ordering::SeqCst);
        self.cancelled.notify_one();
        Ok(CancelOutcome { cancelled: true })
    }
    async fn run_stream(
        &self,
        _ctx: CallContext,
        q: ControlledRun,
        sink: TypedStreamSink<ControlledEvent>,
    ) -> Result<(), ErrorPayload> {
        let mut q = q;
        self.runs.fetch_add(1, Ordering::SeqCst);
        let _ = sink
            .send(ControlledEvent::Event(frame(
                1,
                AgentEvent::RunStarted {
                    session_id: ID.into(),
                    run_id: "r".into(),
                    client_run_id: None,
                    parent_run_id: None,
                },
            )))
            .await;
        if matches!(self.fault, Fault::Stall) {
            _ctx.cancel().cancelled().await;
            return Err(ErrorPayload::new("cancelled"));
        }
        let end = if matches!(
            self.fault,
            Fault::Flood | Fault::FloodStall | Fault::SavedFlood
        ) {
            48
        } else if matches!(self.fault, Fault::NotifyFull) {
            16
        } else {
            2
        };
        for seq in 2..end {
            let _ = sink
                .send(ControlledEvent::Event(frame(
                    seq,
                    AgentEvent::TurnStarted { turn: 1 },
                )))
                .await;
        }
        if matches!(self.fault, Fault::FloodStall) {
            _ctx.cancel().cancelled().await;
            return Err(ErrorPayload::new("cancelled"));
        }
        if matches!(self.fault, Fault::WrongOwner) {
            q.owner.attempt += 1;
        }
        let mut result = RunResult {
            session_id: ID.into(),
            run_id: "r".into(),
            client_run_id: None,
            parent_run_id: None,
            status: RunStatus::Completed,
            stop_reason: Some(StopReason::Stop),
            budget_reason: matches!(self.fault, Fault::Contradiction)
                .then_some(elfin_ir::BudgetExceededReason::MaxTurns),
            error: None,
            final_message: None,
            turns: 1,
            tool_calls: 0,
            usage: elfin_ir::Usage {
                input: 2,
                output: 1,
                cost: Some(elfin_ir::UsageCost {
                    total: 0.03,
                    ..Default::default()
                }),
                ..Default::default()
            },
            unconsumed_steers: vec![],
            event_seq_start: 1,
            event_seq_end: end,
        };
        let event = match self.fault {
            Fault::FailedMismatch => {
                result.status = RunStatus::Failed;
                result.stop_reason = None;
                AgentEvent::RunFailed {
                    result,
                    error: elfin_ir::EngineError::new(
                        elfin_ir::EngineErrorKind::Protocol,
                        "missing",
                    ),
                    partial: None,
                }
            }
            Fault::BudgetMismatch => {
                result.status = RunStatus::BudgetExceeded;
                result.stop_reason = None;
                result.budget_reason = Some(elfin_ir::BudgetExceededReason::WallTime);
                AgentEvent::RunBudgetExceeded {
                    result,
                    reason: elfin_ir::BudgetExceededReason::MaxTurns,
                }
            }
            Fault::UnexpectedError => {
                result.error = Some(elfin_ir::EngineError::new(
                    elfin_ir::EngineErrorKind::Protocol,
                    "contradictory",
                ));
                AgentEvent::RunCompleted { result }
            }
            Fault::Unconsumed | Fault::SavedTail | Fault::SavedFlood => {
                result.unconsumed_steers = vec![vec![elfin_ir::UserContent::text("saved")]];
                AgentEvent::RunCompleted { result }
            }
            _ => AgentEvent::RunCompleted { result },
        };
        let terminal = || ControlledEvent::Terminal {
            event: frame(end, event.clone()),
            evidence: RunEvidence {
                owner: q.owner.clone(),
                commit: CommitOutcome::NotRequired,
                initial_input_observation: InitialInputObservation::NotSubmitted,
                cost_complete: true,
                blockers: vec![],
            },
        };
        if !matches!(self.fault, Fault::Missing) {
            let _ = sink.send(terminal()).await;
        }
        match self.fault {
            Fault::NoClose => _ctx.cancel().cancelled().await,
            Fault::Duplicate => {
                let _ = sink.send(terminal()).await;
            }
            Fault::Trailing => {
                let _ = sink
                    .send(ControlledEvent::Event(frame(
                        end + 1,
                        AgentEvent::TurnStarted { turn: 2 },
                    )))
                    .await;
            }
            Fault::AfterError | Fault::SavedTail => {
                sink.fail_after_drain_payload(ErrorPayload::new("lost close"));
                return Ok(());
            }
            _ => {}
        }
        sink.close();
        Ok(())
    }
}
async fn isolated(
    dir: &TempDir,
    fault: Fault,
) -> (
    App,
    DriverContractClient,
    Arc<Frames>,
    Arc<corin::core::Fiber>,
) {
    let app = App::new();
    app.plugin(
        Arc::new(elfin_session::SessionPlugin::new()),
        json!({"data_dir":dir.path()}),
    )
    .await
    .unwrap();
    let frames = Arc::new(Frames {
        fault,
        runs: AtomicU64::new(0),
        cancels: AtomicU64::new(0),
        cancelled: Notify::new(),
    });
    elfin_contracts::EngineControlService::provide(&app.root, frames.clone()).unwrap();
    let fiber = app
        .plugin(
            Arc::new(DriverPlugin::new(Arc::new(Fixture {
                checks: AtomicU64::new(0),
                unknown: false,
                ..Default::default()
            }))),
            Config::Null,
        )
        .await
        .unwrap();
    let slot = Arc::new(OnceLock::new());
    app.plugin(Arc::new(Front(slot.clone())), Config::Null)
        .await
        .unwrap();
    let client = DriverContractClient::new(slot.get().unwrap());
    (app, client, frames, fiber)
}
pub(super) async fn failed(mut stream: corin::core::TypedAsyncStream<DriverEvent>) {
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            match stream.next().await {
                Ok(Some(event)) => assert!(!matches!(event, DriverEvent::Finished { .. })),
                Ok(None) => panic!("unexpected successful close"),
                Err(_) => break,
            }
        }
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn invalid_terminal_or_close_keeps_the_reservation() {
    for fault in [
        Fault::Missing,
        Fault::Duplicate,
        Fault::Trailing,
        Fault::AfterError,
        Fault::WrongOwner,
        Fault::Contradiction,
        Fault::FailedMismatch,
        Fault::BudgetMismatch,
        Fault::UnexpectedError,
        Fault::NoClose,
    ] {
        let (dir, _, db, g) = setup();
        let (app, client, frames, _) = isolated(&dir, fault).await;
        failed(client.drive_stream(start(&g)).unwrap()).await;
        let after = current(&db);
        assert!(after.pending().is_some());
        assert_eq!(after.rounds(), 0);
        assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
        app.close().await;
    }
}
#[tokio::test]
async fn stalled_downstream_drains_original_run_and_never_advances() {
    let (dir, _, db, g) = setup();
    let (app, client, frames, _) = isolated(&dir, Fault::Flood).await;
    let stream = client.drive_stream(start(&g)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), frames.cancelled.notified())
        .await
        .unwrap();
    failed(stream).await;
    assert_eq!(frames.cancels.load(Ordering::SeqCst), 1);
    assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
    let after = current(&db);
    assert_eq!(after.phase(), Phase::Paused);
    assert_eq!(after.consumed().cost_microusd, 30000);
    app.close().await;
}

struct LoseReply {
    config: SessionPluginConfig,
    begin: bool,
    hits: AtomicU64,
}
impl CallInterceptor for LoseReply {
    fn name(&self) -> &str {
        "lose_written_goal_reply"
    }
    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        _: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        if call.method.as_ref() == "goal_cas" {
            let req: GoalCas = serde_json::from_value(args).unwrap();
            if matches!(
                (self.begin, req.change),
                (true, Change::Begin)
                    | (
                        false,
                        Change::Settle { .. } | Change::Reconcile { .. } | Change::Abandon { .. }
                    )
            ) {
                self.hits.fetch_add(1, Ordering::SeqCst);
                let db = JsonlSessionStore::open(&self.config).unwrap();
                db.control().goal_cas(req, &CancelToken::new()).unwrap();
                return Box::pin(async {
                    Ok(InterceptDecision::Deny(
                        ErrorPayload::new("reply lost").with_certainty("unknown"),
                    ))
                });
            }
        }
        Box::pin(async { Ok(InterceptDecision::Allow) })
    }
}
#[tokio::test]
async fn lost_begin_never_dispatches_and_lost_settlement_is_only_read_back() {
    for begin in [true, false] {
        let (dir, config, db, g) = setup();
        let (app, client, frames, _) = isolated(&dir, Fault::Normal).await;
        let fault = Arc::new(LoseReply {
            begin,
            config,
            hits: AtomicU64::new(0),
        });
        let _guard = app.add_call_interceptor(fault.clone());
        let stream = client.drive_stream(start(&g)).unwrap();
        if begin {
            failed(stream).await;
        } else {
            consume(stream).await;
        }
        let after = current(&db);
        assert_eq!(after.pending().is_some(), begin);
        assert_eq!(frames.runs.load(Ordering::SeqCst), u64::from(!begin));
        assert_eq!(fault.hits.load(Ordering::SeqCst), 1);
        assert_eq!(after.rounds(), u32::from(!begin));
        if !begin {
            assert_eq!(after.consumed().cost_microusd, 30000);
        }
        app.close().await;
    }
}

#[tokio::test]
async fn abandoned_transport_or_unloaded_generation_cannot_replay() {
    for unload in [false, true] {
        let (dir, _, db, g) = setup();
        let (app, client, frames, fiber) = isolated(&dir, Fault::Stall).await;
        let mut stream = client.drive_stream(start(&g)).unwrap();
        tokio::time::timeout(Duration::from_secs(6), async {
            while frames.runs.load(Ordering::SeqCst) == 0 {
                let _ = stream.next().await.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
        if unload {
            tokio::time::timeout(Duration::from_secs(6), fiber.dispose())
                .await
                .unwrap();
            failed(stream).await;
        } else {
            drop(stream);
            tokio::time::timeout(Duration::from_secs(6), async {
                while view(&client).await.drive_id.is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        app.close().await;
        let orphan = current(&db);
        assert!(orphan.pending().is_some());
        assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
        let (app, client, after, _) = isolated(&dir, Fault::Normal).await;
        failed(client.drive_stream(start(&orphan)).unwrap()).await;
        assert_eq!(after.runs.load(Ordering::SeqCst), 0);
        app.close().await;
    }
}

#[tokio::test]
async fn already_cancelled_parent_never_begins() {
    let (dir, _, db, g) = setup();
    let (app, client, frames, _) = isolated(&dir, Fault::Normal).await;
    let cancel = CancelToken::new();
    cancel.cancel();
    let result = client
        .with_options(corin::core::CallOptions::new().with_cancel(cancel))
        .drive_stream(start(&g));
    if let Ok(stream) = result {
        failed(stream).await;
    }
    assert_eq!(current(&db), g);
    assert_eq!(frames.runs.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[tokio::test]
async fn manual_disposition_uses_exact_identity_and_never_grants_dispatch() {
    for abandon in [false, true] {
        let (dir, config, db, g) = setup();
        let p = begin(&db, &g);
        let attempt = owner(&p).attempt;
        let b = apply(
            &db,
            &p,
            p.block(p.key(), attempt, None).unwrap(),
            Change::Block { attempt },
        );
        let (app, client, frames, _) = isolated(&dir, Fault::Normal).await;
        let fault = Arc::new(LoseReply {
            begin: false,
            config,
            hits: AtomicU64::new(0),
        });
        let guard = app.add_call_interceptor(fault.clone());
        if abandon {
            let mut req = Abandon {
                key: b.key().clone(),
                attempt,
                version: 1,
                confirmed: false,
                reason: "unavailable".into(),
            };
            assert!(client.abandon(req.clone()).await.is_err());
            req.confirmed = true;
            client.abandon(req).await.unwrap();
            assert_eq!(current(&db).phase(), Phase::Abandoned);
        } else {
            let proof = Verification {
                attempt,
                version: 1,
                quiescent: true,
                history_and_effects_verified: true,
                executed: false,
                facts: Facts {
                    input: Input::NotSubmitted,
                    cost_complete: true,
                    usage: Usage::default(),
                },
            };
            let request = Reconcile {
                key: b.key().clone(),
                confirmed: true,
                verification: proof,
            };
            let first = client.reconcile(request.clone()).await.unwrap();
            let replay = client.reconcile(request.clone()).await.unwrap();
            assert_eq!(first.goal, replay.goal);
            let mut altered = request;
            altered.verification.facts.usage.active_ms += 1;
            assert!(client.reconcile(altered).await.is_err());
            assert_eq!(current(&db).phase(), Phase::Paused);
        }
        assert_eq!(frames.runs.load(Ordering::SeqCst), 0);
        assert_eq!(fault.hits.load(Ordering::SeqCst), 1);
        guard.run().await;
        app.close().await;
    }
}

#[tokio::test]
async fn ready_after_lost_settle_requires_explicit_restart_and_charges_once() {
    let (dir, config, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    let fault = Arc::new(LoseReply {
        begin: false,
        config,
        hits: AtomicU64::new(0),
    });
    let guard = app.add_call_interceptor(fault.clone());
    gate.release.notify_one();
    failed(client.drive_stream(start(&g)).unwrap()).await;
    let ready = current(&db);
    assert_eq!(ready.phase(), Phase::Ready);
    assert!(ready.pending().is_none());
    assert_eq!(ready.rounds(), 1);
    assert_eq!(ready.consumed().turns, 1);
    assert_eq!(gate.count.load(Ordering::SeqCst), 1);
    assert_eq!(host.checks.load(Ordering::SeqCst), 1);
    assert_eq!(fault.hits.load(Ordering::SeqCst), 1);
    guard.run().await;
    gate.release.notify_one();
    consume(client.drive_stream(start(&ready)).unwrap()).await;
    let done = current(&db);
    assert_eq!(done.phase(), Phase::Completed);
    assert_eq!(done.rounds(), 2);
    assert_eq!(done.consumed().turns, 2);
    assert_eq!(gate.count.load(Ordering::SeqCst), 2);
    app.close().await;
}

#[tokio::test]
async fn stalled_downstream_and_missing_close_block_without_replay() {
    let (dir, _, db, g) = setup();
    let (app, client, frames, _) = isolated(&dir, Fault::FloodStall).await;
    let stream = client.drive_stream(start(&g)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), frames.cancelled.notified())
        .await
        .unwrap();
    failed(stream).await;
    let after = current(&db);
    assert_eq!(frames.cancels.load(Ordering::SeqCst), 1);
    assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
    assert_eq!(after.phase(), Phase::Blocked);
    assert_eq!(after.rounds(), 0);
    app.close().await;
}

#[tokio::test]
async fn pause_after_notification_invalidates_the_second_begin_without_refresh() {
    let (dir, config, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    let pause = Arc::new(PauseBeforeCas {
        config,
        before_second_begin: true,
        pauses: AtomicU64::new(0),
    });
    let guard = app.add_call_interceptor(pause.clone());
    gate.release.notify_one();
    failed(client.drive_stream(start(&g)).unwrap()).await;
    let after = current(&db);
    assert_eq!(after.phase(), Phase::Paused);
    assert!(after.pending().is_none());
    assert_eq!(after.rounds(), 1);
    assert_eq!(gate.count.load(Ordering::SeqCst), 1);
    assert_eq!(host.checks.load(Ordering::SeqCst), 1);
    assert_eq!(pause.pauses.load(Ordering::SeqCst), 2);
    guard.run().await;
    app.close().await;
}

#[tokio::test]
async fn lost_tool_outcome_blocks_the_drive_and_restart_cannot_repeat_the_write() {
    let (dir, config, db, g) = setup();
    let tool = Arc::new(LostTool(AtomicU64::new(0)));
    let (app, client, gate, host) = mount_with_tools(&dir, false, false, Some(tool.clone())).await;
    let events = consume(client.drive_stream(start(&g)).unwrap()).await;
    assert!(!events
        .iter()
        .any(|e| matches!(e, DriverEvent::RoundSettled { .. })));
    let blocked = current(&db);
    assert_eq!(blocked.phase(), Phase::Blocked);
    assert_eq!(blocked.rounds(), 0);
    assert_eq!(tool.0.load(Ordering::SeqCst), 1);
    assert_eq!(gate.count.load(Ordering::SeqCst), 1);
    assert_eq!(host.checks.load(Ordering::SeqCst), 0);
    app.close().await;
    drop(db);
    let reopened = JsonlSessionStore::open(&config).unwrap();
    let (app, client, gate, _) = mount_with_tools(&dir, false, false, Some(tool.clone())).await;
    let mut req = start(&blocked);
    req.version = view(&client).await.version;
    failed(client.drive_stream(req).unwrap()).await;
    assert_eq!(gate.count.load(Ordering::SeqCst), 0);
    assert_eq!(tool.0.load(Ordering::SeqCst), 1);
    assert_eq!(current(&reopened), blocked);
    app.close().await;
}

#[path = "drive_boundaries.rs"]
mod boundaries;

#[tokio::test]
async fn unconsumed_input_is_returned_and_pauses_after_accounting() {
    let (dir, _, db, g) = setup();
    let (app, client, frames, _) = isolated(&dir, Fault::Unconsumed).await;
    let mut stream = client.drive_stream(start(&g)).unwrap();
    let err = loop {
        match stream.next().await {
            Ok(Some(_)) => {}
            Ok(None) => panic!(),
            Err(e) => break corin::core::to_error_payload(e.as_ref()),
        }
    };
    assert_eq!(
        err.detail["unconsumed_steers"],
        json!([[elfin_ir::UserContent::text("saved")]])
    );
    assert_eq!(current(&db).phase(), Phase::Paused);
    assert_eq!(current(&db).rounds(), 1);
    assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
    app.close().await;
}
