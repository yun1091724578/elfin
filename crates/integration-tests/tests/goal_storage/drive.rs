use super::controlled::{Gate, LostTool};
use super::*;
use elfin_driver::{api::*, DriverPlugin};
use std::time::Duration;
use tokio::sync::Notify;

#[derive(Default)]
struct Fixture {
    authority: CancelToken,
    time: AtomicU64,
    stuck: std::sync::atomic::AtomicBool,
    checking: Notify,
    revoke_on_check: std::sync::atomic::AtomicBool,
    revoked: std::sync::atomic::AtomicBool,
    checks: AtomicU64,
    unknown: bool,
}
impl DriverHost for Fixture {
    fn permits(&self, caller: &str, _: &str) -> bool {
        caller == "elfin-cli"
    }
    fn limits(&self, id: &str, def: &Definition) -> Option<Caps> {
        let time = self.time.load(Ordering::SeqCst);
        (id == ID
            && def.checker == "check"
            && def.scope == "src"
            && !self.revoked.load(Ordering::SeqCst))
        .then_some(Caps {
            active_ms: time.checked_sub(1),
            ..Caps::default()
        })
    }
    fn quiescent(&self, _: &str) -> bool {
        true
    }
    fn enter(&self, _: &Key) -> Option<DrivePermit> {
        Some(DrivePermit::new(self.authority.clone(), ()))
    }
    fn check(&self, request: CheckRequest, _: CancelToken) -> BoxFuture<Check> {
        assert!(request.committed_version > 0);
        assert!(request.deadline > tokio::time::Instant::now());
        assert!(request.attempt <= request.key.revision);
        let n = self.checks.fetch_add(1, Ordering::SeqCst);
        self.checking.notify_one();
        if self.stuck.load(Ordering::SeqCst) {
            return Box::pin(std::future::pending());
        }
        if self.revoke_on_check.load(Ordering::SeqCst) {
            self.revoked.store(true, Ordering::SeqCst);
            return Box::pin(async { Check::Satisfied });
        }
        let result = if self.unknown {
            Check::Unknown
        } else if n == 0 {
            Check::Incomplete {
                failure: Failure::new(vec![("case".into(), "assertion".into())]).unwrap(),
                has_next: true,
            }
        } else {
            Check::Satisfied
        };
        Box::pin(async move { result })
    }
}
struct Front(Arc<OnceLock<Ctx>>);
impl Plugin for Front {
    fn name(&self) -> &str {
        "elfin-cli"
    }
    fn inject(&self) -> corin::core::Inject {
        corin::core::Inject::of(&[DRIVER_SERVICE_KEY])
    }
    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
        let _ = self.0.set(ctx);
        Box::pin(async { Ok(()) })
    }
}
async fn mount(
    dir: &TempDir,
    unknown: bool,
    fail: bool,
) -> (App, DriverContractClient, Arc<Gate>, Arc<Fixture>) {
    mount_with_tools(dir, unknown, fail, None).await
}
async fn mount_with_tools(
    dir: &TempDir,
    unknown: bool,
    fail: bool,
    tools: Option<Arc<LostTool>>,
) -> (App, DriverContractClient, Arc<Gate>, Arc<Fixture>) {
    let app = App::new();
    if let Some(t) = &tools {
        elfin_contracts::ToolsContractService::provide(&app.root, t.clone()).unwrap();
    }
    corin::core::set_method_allow_list_for(
        &app,
        Some(
            elfin_host::build_default_method_allow_list().allow_plugin_methods(
                "elfin-cli",
                DRIVER_SERVICE_KEY,
                [
                    "get",
                    "create",
                    "drive_stream",
                    "control",
                    "reconcile",
                    "abandon",
                ],
            ),
        ),
    );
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
    app.plugin(Arc::new(elfin_provider::ProviderPlugin::with_transport(gate.clone())),json!({
        "providers":{"oai":{"api":"openai-completions","base_url":"http://mock.local/v1"}},
        "models":{"m":{"id":"gpt-4o","provider":"oai","cost":{"input":1.0,"output":1.0,"cache_read":0.0,"cache_write":0.0}}},"default_model":"m"
    })).await.unwrap();
    app.plugin(
        Arc::new(elfin_engine::EnginePlugin::new()),
        if tools.is_some() {
            // Only the isolated counter fixture simulates writes.
            json!({"require_session_service":true,"approval_mode":"allow_all"})
        } else {
            json!({"require_session_service":true})
        },
    )
    .await
    .unwrap();
    let host = Arc::new(Fixture {
        checks: AtomicU64::new(0),
        unknown,
        ..Default::default()
    });
    app.plugin(Arc::new(DriverPlugin::new(host.clone())), Config::Null)
        .await
        .unwrap();
    let slot = Arc::new(OnceLock::new());
    app.plugin(Arc::new(Front(slot.clone())), Config::Null)
        .await
        .unwrap();
    let client = DriverContractClient::new(slot.get().unwrap());
    (app, client, gate, host)
}
fn start(g: &Goal) -> Start {
    Start {
        key: g.key().clone(),
        version: g.expected_version(),
    }
}
async fn consume(mut stream: corin::core::AsyncStream) -> Vec<DriverEvent> {
    tokio::time::timeout(Duration::from_secs(12), async {
        let mut out = vec![];
        while let Some(v) = stream.next().await.unwrap() {
            out.push(serde_json::from_value(v).unwrap());
        }
        assert!(matches!(out.last(), Some(DriverEvent::Finished { .. })));
        out
    })
    .await
    .unwrap()
}
async fn entered(gate: &Gate) {
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
}
async fn view(client: &DriverContractClient) -> View {
    client
        .get(SessionLoadRequest {
            session_id: ID.into(),
        })
        .await
        .unwrap()
}
#[tokio::test]
async fn two_rounds_commit_one_real_input_and_use_one_drive() {
    let (dir, _, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    assert!(DriverContractClient::new(&app.root)
        .get(SessionLoadRequest {
            session_id: ID.into()
        })
        .await
        .is_err());
    let stream = client.drive_stream(start(&g)).unwrap();
    let release = async {
        for _ in 0..2 {
            entered(&gate).await;
            gate.release.notify_one();
        }
    };
    let (frames, ()) = tokio::join!(consume(stream), release);
    assert_eq!(
        frames
            .iter()
            .filter(|f| matches!(f, DriverEvent::RoundSettled { .. }))
            .count(),
        2
    );
    let saved = current(&db);
    assert_eq!(saved.phase(), Phase::Completed);
    assert_eq!(saved.rounds(), 2);
    assert_eq!(saved.consumed().turns, 2);
    assert_eq!(gate.count.load(Ordering::SeqCst), 2);
    assert_eq!(host.checks.load(Ordering::SeqCst), 2);
    assert!(view(&client).await.drive_id.is_none());
    let record = db.load(ID).unwrap().unwrap();
    assert_eq!(record.messages.iter().filter(|m|matches!(m,Message::User{content,synthetic:false,..} if content==&vec![elfin_ir::UserContent::text("goal")])).count(),1);
    assert!(record.messages.iter().any(|m| matches!(
        m,
        Message::User {
            synthetic: true,
            ..
        }
    )));
    app.close().await;
}
#[tokio::test]
async fn unknown_check_and_not_required_never_auto_continue() {
    for fail in [false, true] {
        let (dir, _, db, g) = setup();
        let (app, client, gate, host) = mount(&dir, true, fail).await;
        gate.release.notify_one();
        consume(client.drive_stream(start(&g)).unwrap()).await;
        let saved = current(&db);
        assert_eq!(saved.phase(), Phase::Paused);
        assert_eq!(saved.rounds(), 1);
        assert_eq!(saved.initial_input_committed(), !fail);
        assert_eq!(saved.cost_complete(), !fail);
        assert_eq!(host.checks.load(Ordering::SeqCst), u64::from(!fail));
        assert_eq!(gate.count.load(Ordering::SeqCst), 1);
        app.close().await;
    }
}
#[tokio::test]
async fn pause_then_resume_rejects_old_drive_and_cancel_keeps_original_stream() {
    let (dir, _, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    let stream = client.drive_stream(start(&g)).unwrap();
    entered(&gate).await;
    let first = view(&client).await;
    let key = first.goal.unwrap().key;
    for id in [None, Some("stale".into())] {
        assert!(client
            .control(StopRequest {
                key: key.clone(),
                action: Stop::Cancel,
                expected_drive_id: id
            })
            .await
            .is_err());
    }
    client
        .control(StopRequest {
            key: key.clone(),
            action: Stop::Pause,
            expected_drive_id: first.drive_id.clone(),
        })
        .await
        .unwrap();
    gate.release.notify_one();
    consume(stream).await;
    let paused = current(&db);
    assert_eq!(paused.phase(), Phase::Paused);
    let stream = client.drive_stream(start(&paused)).unwrap();
    entered(&gate).await;
    let now = view(&client).await;
    assert_ne!(first.drive_id, now.drive_id);
    assert!(client
        .control(StopRequest {
            key,
            action: Stop::Cancel,
            expected_drive_id: first.drive_id
        })
        .await
        .is_err());
    client
        .control(StopRequest {
            key: now.goal.unwrap().key,
            action: Stop::Cancel,
            expected_drive_id: now.drive_id,
        })
        .await
        .unwrap();
    consume(stream).await;
    assert_eq!(current(&db).phase(), Phase::Cancelled);
    assert_eq!(host.checks.load(Ordering::SeqCst), 0);
    assert_eq!(gate.count.load(Ordering::SeqCst), 2);
    app.close().await;
}

#[path = "drive_faults.rs"]
mod faults;

struct PauseBeforeCas {
    config: SessionPluginConfig,
    before_second_begin: bool,
    pauses: AtomicU64,
}
impl corin::core::CallInterceptor for PauseBeforeCas {
    fn name(&self) -> &str {
        "pause_before_goal_cas"
    }
    fn before_call(
        &self,
        call: corin::core::CallInvocation,
        args: Config,
        _: CancelToken,
    ) -> BoxFuture<Result<corin::core::InterceptDecision, corin::core::ErrorPayload>> {
        if call.method.as_ref() == "goal_cas" {
            let req: GoalCas = serde_json::from_value(args).unwrap();
            if matches!(
                (self.before_second_begin, req.change),
                (false, Change::Settle { .. }) | (true, Change::Begin)
            ) && self.pauses.fetch_add(1, Ordering::SeqCst)
                == u64::from(self.before_second_begin)
            {
                let db = JsonlSessionStore::open(&self.config).unwrap();
                let g = current(&db);
                apply(
                    &db,
                    &g,
                    stop(&g, Stop::Pause),
                    Change::Stop(StopIntent::Pause),
                );
            }
        }
        Box::pin(async { Ok(corin::core::InterceptDecision::Allow) })
    }
}
#[tokio::test]
async fn pause_winning_settlement_recomputes_without_a_second_check_or_run() {
    let (dir, config, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    let pause = Arc::new(PauseBeforeCas {
        config,
        before_second_begin: false,
        pauses: AtomicU64::new(0),
    });
    let _guard = app.add_call_interceptor(pause.clone());
    gate.release.notify_one();
    consume(client.drive_stream(start(&g)).unwrap()).await;
    let after = current(&db);
    assert_eq!(after.phase(), Phase::Paused);
    assert_eq!(after.rounds(), 1);
    assert_eq!(after.consumed().turns, 1);
    assert_eq!(gate.count.load(Ordering::SeqCst), 1);
    assert_eq!(host.checks.load(Ordering::SeqCst), 1);
    assert_eq!(pause.pauses.load(Ordering::SeqCst), 2);
    app.close().await;
}

#[tokio::test]
async fn explicit_create_is_conditional_and_does_not_start_a_run() {
    let (dir, _, db, g) = setup();
    let (app, client, gate, _) = mount(&dir, false, false).await;
    let cancelled = client
        .control(StopRequest {
            key: g.key().clone(),
            expected_drive_id: None,
            action: Stop::Cancel,
        })
        .await
        .unwrap();
    let req = Create {
        session_id: ID.into(),
        instance: g.key().instance,
        version: g.expected_version(),
        replace: Some(cancelled.goal.unwrap().key),
        definition: g.definition().clone(),
    };
    let next = client.create(req.clone()).await.unwrap().goal.unwrap();
    assert_ne!(next.key.goal_id, g.key().goal_id);
    assert_eq!(current(&db).phase(), Phase::Ready);
    assert!(client.create(req).await.is_err());
    assert_eq!(gate.count.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[path = "isolated.rs"]
mod isolated;
