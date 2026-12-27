use super::*;
use elfin_contracts::EngineControlClient;
use elfin_ir::{CancelRequest, RunStatus, SteerRequest};
use elfin_provider::{HttpRequest, HttpResponse, HttpTransport, ProviderPlugin};
use std::time::Duration;
use tokio::sync::Notify;

pub(super) struct Gate {
    pub(super) entered: Notify,
    pub(super) release: Notify,
    pub(super) count: AtomicU64,
    pub(super) fail: bool,
    pub(super) tools: bool,
}

#[async_trait::async_trait]
impl HttpTransport for Gate {
    async fn send(&self, _: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_one();
        if !self.tools {
            self.release.notified().await;
        }
        let (status, kind, body) = if self.tools && self.count.load(Ordering::SeqCst) == 1 {
            let calls:Vec<_>=(0..2).map(|i|json!({"index":i,"id":format!("write{i}"),"type":"function","function":{"name":"write_once","arguments":"{}"}})).collect();
            let message = json!({"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":calls}}]});
            let done = json!({"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":20,"completion_tokens":5}});
            (
                200,
                "text/event-stream",
                format!("data: {message}\n\ndata: {done}\n\ndata: [DONE]\n\n"),
            )
        } else if self.fail {
            (
                400,
                "application/json",
                r#"{"error":{"message":"invalid request"}}"#.to_owned(),
            )
        } else {
            let message = json!({"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","content":"done"}}]});
            let done = json!({"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":5}});
            (
                200,
                "text/event-stream",
                format!("data: {message}\n\ndata: {done}\n\ndata: [DONE]\n\n"),
            )
        };
        Ok(HttpResponse {
            status,
            headers: [("content-type".to_string(), kind.to_string())].into(),
            body: Box::pin(futures_util::stream::iter([Ok(bytes::Bytes::from(body))])),
        })
    }
}
struct Driver(Arc<OnceLock<Ctx>>);
impl Plugin for Driver {
    fn name(&self) -> &str {
        "elfin-driver"
    }
    fn inject(&self) -> corin::core::Inject {
        corin::core::Inject::of(&[ENGINE_CONTROL_KEY])
    }
    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
        let _ = self.0.set(ctx);
        Box::pin(async { Ok(()) })
    }
}

async fn mount(dir: &TempDir, fail: bool) -> (App, EngineControlClient, Arc<Gate>) {
    mount_with_stop(dir, fail, false).await
}

struct StopOnce(AtomicU64);
impl elfin_contracts::HookContract for StopOnce {
    fn status(
        &self,
        _: corin::CallContext,
    ) -> BoxFuture<Result<elfin_ir::HookStatus, corin::ErrorPayload>> {
        Box::pin(async { Err(corin::ErrorPayload::new("status unavailable in fixture")) })
    }
    fn trust_project(
        &self,
        _: corin::CallContext,
    ) -> BoxFuture<Result<elfin_ir::HookTrustResult, corin::ErrorPayload>> {
        Box::pin(async {
            Err(corin::ErrorPayload::new(
                "trust changes disabled in fixture",
            ))
        })
    }
    fn revoke_project(
        &self,
        _: corin::CallContext,
    ) -> BoxFuture<Result<elfin_ir::HookTrustResult, corin::ErrorPayload>> {
        Box::pin(async {
            Err(corin::ErrorPayload::new(
                "trust changes disabled in fixture",
            ))
        })
    }
    fn run(
        &self,
        _: corin::CallContext,
        req: elfin_ir::HookRunRequest,
    ) -> BoxFuture<Result<elfin_ir::HookRunOutcome, corin::ErrorPayload>> {
        let mut out = elfin_ir::HookRunOutcome::allow();
        if req.event == elfin_ir::HookEvent::Stop && self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            out.decision = elfin_ir::HookDecision::Block;
            out.reason = Some("continue once".into());
        }
        Box::pin(async move { Ok(out) })
    }
}

async fn mount_with_stop(
    dir: &TempDir,
    fail: bool,
    extra: bool,
) -> (App, EngineControlClient, Arc<Gate>) {
    mount_scenario(dir, fail, extra, None).await
}
async fn mount_scenario(
    dir: &TempDir,
    fail: bool,
    extra: bool,
    tools: Option<Arc<LostTool>>,
) -> (App, EngineControlClient, Arc<Gate>) {
    let (app, driver, gate) = mount_driver_ctx(dir, fail, extra, tools).await;
    (app, EngineControlClient::new(&driver), gate)
}

async fn mount_driver_ctx(
    dir: &TempDir,
    fail: bool,
    extra: bool,
    tools: Option<Arc<LostTool>>,
) -> (App, Ctx, Arc<Gate>) {
    let app = App::new();
    if let Some(t) = &tools {
        elfin_contracts::ToolsContractService::provide(&app.root, t.clone()).unwrap();
    }
    if extra {
        elfin_contracts::HookContractService::provide(
            &app.root,
            Arc::new(StopOnce(AtomicU64::new(0))),
        )
        .unwrap();
    }
    elfin_host::install_default_rbac(&app);
    let gate = Arc::new(Gate {
        entered: Notify::new(),
        release: Notify::new(),
        count: AtomicU64::new(0),
        fail,
        tools: tools.is_some(),
    });
    app.plugin(
        Arc::new(elfin_session::SessionPlugin::new()),
        json!({"data_dir":dir.path()}),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(gate.clone())),
        json!({
            "providers":{"oai":{"api":"openai-completions","base_url":"http://mock.local/v1"}},
            "models":{"m":{"id":"gpt-4o","provider":"oai","cost":{"input":1.0,"output":1.0,"cache_read":0.0,"cache_write":0.0}}},"default_model":"m"
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(elfin_engine::EnginePlugin::new()),
        // Only the in-memory counter fixture provides a tool. Authorize its
        // simulated write so a denied call cannot masquerade as a lost result.
        if tools.is_some() {
            json!({"require_session_service":true,"approval_mode":"allow_all"})
        } else {
            json!({"require_session_service":true})
        },
    )
    .await
    .unwrap();
    let slot = Arc::new(OnceLock::new());
    app.plugin(Arc::new(Driver(slot.clone())), Config::Null)
        .await
        .unwrap();
    (app, slot.get().unwrap().clone(), gate)
}
fn request(p: &Goal) -> ControlledRun {
    ControlledRun {
        owner: owner(p),
        version: p.expected_version(),
        request: RunRequest::user_text(ID, p.definition().objective.clone()),
    }
}
async fn terminal(mut stream: corin::core::TypedAsyncStream<ControlledEvent>) -> ControlledEvent {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = stream.next().await.unwrap().unwrap();
            if let ControlledEvent::Event(ref ordinary) = event {
                assert!(!ordinary.is_terminal());
                continue;
            }
            assert!(stream.next().await.unwrap().is_none());
            return event;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn controlled_wire_stream_preserves_refusals_and_terminal_evidence() {
    for cancelled in [true, false] {
        let (dir, _, db, g) = setup();
        let p = begin(&db, &g);
        let (app, driver, gate) = mount_driver_ctx(&dir, false, false, None).await;
        if cancelled {
            apply(
                &db,
                &p,
                stop(&p, Stop::Cancel),
                Change::Stop(StopIntent::Cancel),
            );
        }
        gate.release.notify_one();
        let mut stream = driver
            .call_iface_stream(ENGINE_CONTROL_KEY, 1, "run_stream", json!(request(&p)))
            .unwrap();
        let mut started = false;
        loop {
            let frame = stream.next().await.unwrap().unwrap();
            match serde_json::from_value::<ControlledEvent>(frame).unwrap() {
                ControlledEvent::Event(event) => {
                    assert!(!cancelled && !event.is_terminal());
                    started = true;
                }
                ControlledEvent::Refused {
                    owner: actual,
                    reason,
                } => {
                    assert!(cancelled && !started);
                    assert_eq!(actual, owner(&p));
                    assert!(matches!(reason, AdmissionRefusal::CancelledBeforeStart));
                    break;
                }
                ControlledEvent::Terminal { event, evidence } => {
                    assert!(!cancelled && started);
                    assert_eq!(
                        event.terminal_result().unwrap().status,
                        RunStatus::Completed
                    );
                    assert_eq!(evidence.owner, owner(&p));
                    assert!(matches!(evidence.commit, CommitOutcome::Confirmed { .. }));
                    break;
                }
            }
        }
        assert!(stream.next().await.unwrap().is_none());
        assert_eq!(gate.count.load(Ordering::SeqCst), u64::from(!cancelled));
        app.close().await;
    }
}

#[tokio::test]
async fn matching_cancel_settles_the_original_stream_and_fences_ordinary_controls() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let (app, driver, gate) = mount(&dir, false).await;
    let ordinary = EngineContractClient::new(&app.root);
    let mut req = request(&p);
    req.request.budget = Some(elfin_ir::TurnBudget {
        max_cost_usd: Some(1.0),
        ..Default::default()
    });
    let stream = driver.run_stream(req).unwrap();
    tokio::time::timeout(Duration::from_secs(6), gate.entered.notified())
        .await
        .unwrap();
    assert!(
        !ordinary
            .cancel(CancelRequest {
                session_id: ID.into()
            })
            .await
            .unwrap()
            .cancelled
    );
    assert!(ordinary
        .steer(SteerRequest::user_text(ID, "late"))
        .await
        .is_err());
    for wrong in [
        Owner {
            goal_id: "other".into(),
            ..owner(&p)
        },
        Owner {
            instance: p.key().instance ^ 1,
            ..owner(&p)
        },
        Owner {
            attempt: 99,
            ..owner(&p)
        },
    ] {
        assert!(!driver.cancel_attempt(wrong).await.unwrap().cancelled);
    }
    let cancelled = apply(
        &db,
        &p,
        stop(&p, Stop::Cancel),
        Change::Stop(StopIntent::Cancel),
    );
    assert!(driver.cancel_attempt(owner(&p)).await.unwrap().cancelled);
    let ControlledEvent::Terminal { event, evidence } = terminal(stream).await else {
        panic!()
    };
    assert_eq!(
        event.terminal_result().unwrap().status,
        RunStatus::Cancelled
    );
    assert_eq!(evidence.owner, owner(&p));
    assert!(!evidence.cost_complete);
    assert!(evidence.blockers.contains(&ExecutionBlocker::MissingUsage));
    assert!(!driver.cancel_attempt(owner(&p)).await.unwrap().cancelled);
    assert_eq!(current(&db), cancelled);
    app.close().await;
}

#[tokio::test]
async fn cancel_before_registration_returns_not_executed_and_no_provider_request() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let (app, driver, gate) = mount(&dir, false).await;
    apply(
        &db,
        &p,
        stop(&p, Stop::Cancel),
        Change::Stop(StopIntent::Cancel),
    );
    assert!(!driver.cancel_attempt(owner(&p)).await.unwrap().cancelled);
    let outcome = terminal(driver.run_stream(request(&p)).unwrap()).await;
    assert!(matches!(
        outcome,
        ControlledEvent::Refused {
            reason: AdmissionRefusal::CancelledBeforeStart,
            ..
        }
    ));
    assert_eq!(gate.count.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[tokio::test]
async fn controlled_terminal_distinguishes_no_commit_from_real_input() {
    for fail in [false, true] {
        let (dir, _, db, g) = setup();
        let p = begin(&db, &g);
        let (app, driver, gate) = mount(&dir, fail).await;
        gate.release.notify_one();
        let ControlledEvent::Terminal { event, evidence } =
            terminal(driver.run_stream(request(&p)).unwrap()).await
        else {
            panic!()
        };
        let res = event.terminal_result().unwrap();
        let saved = db.load(ID).unwrap().unwrap();
        if fail {
            assert_eq!(res.status, RunStatus::Failed);
            assert_eq!(evidence.commit, CommitOutcome::NotRequired);
            assert_eq!(
                evidence.initial_input_observation,
                InitialInputObservation::NotSubmitted
            );
            assert_eq!(saved.version, 1);
            assert!(!evidence.cost_complete);
        } else {
            assert_eq!(res.status, RunStatus::Completed, "{:?}", res.error);
            assert!(saved.version > 1);
            assert_eq!(
                evidence.commit,
                CommitOutcome::Confirmed {
                    instance: p.key().instance,
                    version: saved.version
                }
            );
            assert_eq!(
                evidence.initial_input_observation,
                InitialInputObservation::Committed
            );
            assert!(evidence.cost_complete);
        }
        assert_eq!(gate.count.load(Ordering::SeqCst), 1);
        assert_eq!(current(&db), p);
        app.close().await;
    }
}

#[tokio::test]
async fn diagnostic_and_admission_leave_unpaired_history_untouched() {
    let (dir, _, db, g) = setup();
    db.append(
        ID,
        1,
        SessionAppend {
            messages: vec![super::review::missing_result()],
            ..Default::default()
        },
    )
    .unwrap();
    let ready = apply(
        &db,
        &g,
        g.start(g.key(), 2, Caps::default()).unwrap(),
        Change::Start,
    );
    let p = begin(&db, &ready);
    let bytes = fs::read(db.session_path(ID)).unwrap();
    let (app, driver, gate) = mount(&dir, false).await;
    let req = confirmation(&p, 2, "x").target;
    assert!(matches!(
        driver.check_history(req).await.unwrap(),
        HistoryCheck::Checked {
            paired: false,
            version: 2,
            ..
        }
    ));
    let mut wrong = request(&p);
    wrong.version = 1;
    assert!(matches!(
        terminal(driver.run_stream(wrong).unwrap()).await,
        ControlledEvent::Refused {
            reason: AdmissionRefusal::VersionConflict,
            ..
        }
    ));
    assert!(matches!(
        terminal(driver.run_stream(request(&p)).unwrap()).await,
        ControlledEvent::Refused {
            reason: AdmissionRefusal::HistoryInvalid,
            ..
        }
    ));
    assert_eq!(gate.count.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(db.session_path(ID)).unwrap(), bytes);
    app.close().await;
}

#[tokio::test]
async fn required_write_failure_after_confirmed_input_invalidates_receipt() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let (app, driver, gate) = mount_with_stop(&dir, false, true).await;
    let stream = driver.run_stream(request(&p)).unwrap();
    for i in 1..=2 {
        tokio::time::timeout(Duration::from_secs(8), gate.entered.notified())
            .await
            .unwrap();
        assert_eq!(gate.count.load(Ordering::SeqCst), i);
        if i == 1 {
            gate.release.notify_one();
        }
    }
    let confirmed = db.load(ID).unwrap().unwrap().version;
    assert!(confirmed > 1);
    let attempt = owner(&p).attempt;
    let held = apply(
        &db,
        &p,
        p.block(p.key(), attempt, None).unwrap(),
        Change::Block { attempt },
    );
    gate.release.notify_one();
    let ControlledEvent::Terminal { evidence, .. } = terminal(stream).await else {
        panic!()
    };
    assert_eq!(evidence.commit, CommitOutcome::Unconfirmed);
    assert_eq!(
        evidence.initial_input_observation,
        InitialInputObservation::Committed
    );
    assert!(evidence
        .blockers
        .contains(&ExecutionBlocker::RequiredWriteFailed));
    assert_eq!(db.load(ID).unwrap().unwrap().version, confirmed);
    assert_eq!(current(&db), held);
    app.close().await;
}

#[tokio::test]
async fn rpc_cancel_is_not_a_business_terminal() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let (app, driver, gate) = mount(&dir, false).await;
    let cancel = CancelToken::new();
    let mut stream = driver
        .with_options(corin::core::CallOptions::new().with_cancel(cancel.clone()))
        .run_stream(request(&p))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(8), gate.entered.notified())
        .await
        .unwrap();
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.next().await {
                Err(_) => break,
                Ok(Some(v)) => assert!(matches!(v, ControlledEvent::Event(_))),
                Ok(None) => panic!("cancelled transport closed successfully"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(current(&db), p);
    app.close().await;
}

#[tokio::test]
async fn committed_input_cannot_be_sent_again_and_continuation_is_synthetic() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let (app, driver, gate) = mount(&dir, false).await;
    gate.release.notify_one();
    let ControlledEvent::Terminal { evidence, .. } =
        terminal(driver.run_stream(request(&p)).unwrap()).await
    else {
        panic!()
    };
    assert_eq!(
        evidence.initial_input_observation,
        InitialInputObservation::Committed
    );
    let v = db.load(ID).unwrap().unwrap().version;
    let mut r = report(&p, v);
    r.commit = Commit::Confirmed {
        instance: g.key().instance,
        version: v,
    };
    r.check = Check::Unknown;
    let paused = apply(
        &db,
        &p,
        p.settle(p.key(), r).unwrap(),
        Change::Settle {
            attempt: owner(&p).attempt,
        },
    );
    let ready = apply(
        &db,
        &paused,
        paused.start(paused.key(), v, Caps::default()).unwrap(),
        Change::Start,
    );
    let next = begin(&db, &ready);
    assert!(matches!(
        terminal(driver.run_stream(request(&next)).unwrap()).await,
        ControlledEvent::Refused {
            reason: AdmissionRefusal::InputMismatch,
            ..
        }
    ));
    let mut req = request(&next);
    req.request = RunRequest::resume(ID);
    gate.release.notify_one();
    let ControlledEvent::Terminal { event, evidence } =
        terminal(driver.run_stream(req).unwrap()).await
    else {
        panic!()
    };
    assert_eq!(
        event.terminal_result().unwrap().status,
        RunStatus::Completed
    );
    assert_eq!(
        evidence.initial_input_observation,
        InitialInputObservation::NotSubmitted
    );
    let saved = db.load(ID).unwrap().unwrap();
    assert_eq!(
        saved
            .messages
            .iter()
            .filter(|m| matches!(
                m,
                Message::User {
                    synthetic: false,
                    ..
                }
            ))
            .count(),
        2
    );
    assert!(saved.messages.iter().any(|m| matches!(
        m,
        Message::User {
            synthetic: true,
            ..
        }
    )));
    assert_eq!(gate.count.load(Ordering::SeqCst), 2);
    app.close().await;
}

#[tokio::test]
async fn only_host_can_confirm_via_engine_without_releasing_pending() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let c = CancelToken::new();
    let mut delta = mark(&p, 1, "x");
    delta
        .delta
        .messages
        .insert(0, super::review::missing_result());
    db.controlled_append(delta, &c).unwrap();
    let (app, driver, _) = mount(&dir, false).await;
    let host = EngineControlClient::new(&app.root);
    let req = confirmation(&p, 2, "x");
    assert!(driver.confirm_effect(req.clone()).await.is_err());
    assert!(host.cancel_attempt(owner(&p)).await.is_err());
    assert!(matches!(
        driver.check_history(req.target.clone()).await.unwrap(),
        HistoryCheck::Checked {
            paired: true,
            effects_verified: false,
            ..
        }
    ));
    assert_eq!(host.confirm_effect(req.clone()).await.unwrap().version, 3);
    assert_eq!(host.confirm_effect(req.clone()).await.unwrap().version, 3);
    assert!(matches!(
        driver
            .check_history(ControlledRead {
                version: 3,
                ..req.target
            })
            .await
            .unwrap(),
        HistoryCheck::Checked {
            paired: true,
            effects_verified: true,
            ..
        }
    ));
    assert_eq!(current(&db), p);
    app.close().await;
}

#[tokio::test]
async fn initial_input_requires_one_exact_text_before_dispatch() {
    let (dir, _, db, g) = setup();
    let p = begin(&db, &g);
    let (app, driver, gate) = mount(&dir, false).await;
    for input in [
        vec![elfin_ir::UserContent::Image(elfin_ir::ImageContent {
            data: "AA==".into(),
            mime_type: "image/png".into(),
            is_url: false,
        })],
        vec![elfin_ir::UserContent::text("work")],
        vec![
            elfin_ir::UserContent::text("goal"),
            elfin_ir::UserContent::text("extra"),
        ],
        vec![elfin_ir::UserContent::text("x".repeat(16385))],
    ] {
        let mut req = request(&p);
        req.request.input = input;
        gate.release.notify_one();
        assert!(matches!(
            terminal(driver.run_stream(req).unwrap()).await,
            ControlledEvent::Refused {
                reason: AdmissionRefusal::InputMismatch,
                ..
            }
        ));
    }
    assert_eq!(gate.count.load(Ordering::SeqCst), 0);
    assert_eq!(db.load(ID).unwrap().unwrap().version, 1);
    app.close().await;
}

use corin::core::{CallContext, ErrorPayload, StreamSink};
use elfin_contracts::ToolsContract;
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec};

pub(super) struct LostTool(pub(super) AtomicU64);
#[corin::service_impl]
impl ToolsContract for LostTool {
    async fn release_session(&self, _ctx: CallContext, _id: String) -> Result<(), ErrorPayload> {
        Ok(())
    }
    async fn list(&self, _ctx: CallContext) -> Result<Vec<ToolSpec>, ErrorPayload> {
        Ok(vec![ToolSpec::serial(elfin_ir::ToolDefinition {
            name: "write_once".into(),
            description: "test".into(),
            parameters: json!({"type":"object","properties":{}}),
            strict: None,
        })])
    }
    async fn execute(
        &self,
        _ctx: CallContext,
        _req: ToolExecutionRequest,
    ) -> Result<ToolExecutionOutput, ErrorPayload> {
        unreachable!()
    }
    async fn execute_stream(
        &self,
        _ctx: CallContext,
        _req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> Result<(), ErrorPayload> {
        self.0.fetch_add(1, Ordering::SeqCst);
        sink.close();
        Ok(())
    }
}

#[tokio::test]
async fn lost_tool_result_stops_next_serial_call_and_model_and_survives_restart() {
    let (dir, cfg, db, g) = setup();
    let p = begin(&db, &g);
    let tools = Arc::new(LostTool(AtomicU64::new(0)));
    let (app, driver, gate) = mount_scenario(&dir, false, false, Some(tools.clone())).await;
    let ControlledEvent::Terminal { event, evidence } =
        terminal(driver.run_stream(request(&p)).unwrap()).await
    else {
        panic!()
    };
    assert_eq!(tools.0.load(Ordering::SeqCst), 1, "{event:?}");
    assert_eq!(gate.count.load(Ordering::SeqCst), 1);
    assert!(evidence.blockers.contains(&ExecutionBlocker::UnknownEffect));
    app.close().await;
    drop(db);
    let reopened = JsonlSessionStore::open(&cfg).unwrap();
    let saved = reopened.load(ID).unwrap().unwrap();
    assert_eq!(saved.recovery.effects.len(), 1);
    assert!(saved.recovery.effects[0].evidence.is_none());
    assert_eq!(current(&reopened), p);
}
