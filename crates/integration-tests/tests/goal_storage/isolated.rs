use super::*;
use elfin_host::isolated_driver::{Binding, Handoff, IsolatedDriver, SCOPE, TARGET};
use elfin_provider::ProviderPlugin;

struct Env {
    session: TempDir,
    workspace: TempDir,
    build: TempDir,
    instance: u64,
    gate: Arc<Gate>,
}
impl Env {
    fn new() -> Self {
        let session = TempDir::new("bound-session");
        let workspace = TempDir::new("bound-workspace");
        let build = TempDir::new("bound-build");
        fs::create_dir(workspace.path().join("src")).unwrap();
        fs::write(
            workspace.path().join(SCOPE),
            "pub const RADIX: u32 = 10;\npub const WIDTH: usize = 2;\n",
        )
        .unwrap();
        let db =
            JsonlSessionStore::open(&SessionPluginConfig::new(session.path().to_string_lossy()))
                .unwrap();
        db.append(
            ID,
            0,
            SessionAppend {
                messages: vec![Message::user_text("init")],
                ..Default::default()
            },
        )
        .unwrap();
        let instance = db.load(ID).unwrap().unwrap().instance.unwrap();
        let gate = Arc::new(Gate {
            entered: Notify::new(),
            release: Notify::new(),
            count: AtomicU64::new(0),
            fail: false,
            tools: false,
        });
        Self {
            session,
            workspace,
            build,
            instance,
            gate,
        }
    }
    fn binding(&self) -> Binding {
        let mut session = SessionPluginConfig::new(self.session.path().to_string_lossy());
        session.create_dir_if_missing = false;
        Binding {
            workspace: self.workspace.path().into(),
            build_root: self.build.path().into(),
            cargo: env!("CARGO").into(),
            session,
            session_id: ID.into(),
            instance: self.instance,
            definition: Definition {
                objective: "goal".into(),
                scope: SCOPE.into(),
                checker: TARGET.into(),
                limits: Limits {
                    rounds: 2,
                    active_ms: 110000,
                    no_progress: 2,
                    total_turns: Some(4),
                    total_tools: Some(2),
                    total_cost_microusd: None,
                },
            },
            caps: Caps::default(),
        }
    }
    async fn open(&self, b: Binding) -> Result<IsolatedDriver, elfin_host::HostStackError> {
        IsolatedDriver::open(
            b,
            ProviderPlugin::with_transport(self.gate.clone()),
            provider_config(),
        )
        .await
    }
    async fn create(&self, client: &DriverContractClient) -> Start {
        let v = view(client).await;
        let created = client
            .create(Create {
                session_id: ID.into(),
                instance: v.instance,
                version: v.version,
                replace: None,
                definition: self.binding().definition,
            })
            .await
            .unwrap();
        Start {
            key: created.goal.unwrap().key,
            version: created.version,
        }
    }
}
#[tokio::test]
async fn dedicated_host_excludes_aliases_other_sessions_and_duplicate_owners() {
    let e = Env::new();
    let mut b = e.binding();
    b.build_root = e.workspace.path().join("src");
    assert!(e.open(b).await.is_err());
    let mut b = e.binding();
    b.instance ^= 1;
    assert!(e.open(b).await.is_err());
    let h = e.open(e.binding()).await.unwrap();
    assert!(e.open(e.binding()).await.is_err());
    let second = Env::new();
    let mut shared = second.binding();
    shared.workspace = e.workspace.path().into();
    assert!(second.open(shared).await.is_err());
    let mut req = e.create(h.client()).await;
    req.key.instance ^= 1;
    let err = match h.client().drive_stream(req) {
        Err(err) => err,
        Ok(mut stream) => stream.next().await.unwrap_err(),
    };
    assert_eq!(
        corin::core::to_error_payload(err.as_ref()).code,
        "host.drive_closed"
    );
    assert!(h
        .client()
        .get(SessionLoadRequest {
            session_id: "unbound".into()
        })
        .await
        .is_err());
    h.close().await;
    let reopened = e.open(e.binding()).await.unwrap();
    assert!(view(reopened.client()).await.goal.is_some());
    reopened.close().await;
}
#[tokio::test]
async fn revoke_during_run_closes_execution_and_never_replays() {
    let e = Env::new();
    let h = e.open(e.binding()).await.unwrap();
    let req = e.create(h.client()).await;
    let stream = h.client().drive_stream(req.clone()).unwrap();
    entered(&e.gate).await;
    assert!(!h.drained());
    h.revoke();
    super::faults::failed(stream).await;
    if let Ok(stream) = h.client().drive_stream(req) {
        super::faults::failed(stream).await;
    }
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 1);
    assert!(view(h.client())
        .await
        .goal
        .unwrap()
        .state
        .pending()
        .is_some());
    h.close().await;
}
#[tokio::test]
async fn changed_fixture_cannot_reach_provider() {
    let e = Env::new();
    let h = e.open(e.binding()).await.unwrap();
    let req = e.create(h.client()).await;
    fs::write(e.workspace.path().join(SCOPE), "different").unwrap();
    if let Ok(stream) = h.client().drive_stream(req) {
        super::faults::failed(stream).await;
    }
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 0);
    h.close().await;
}
#[tokio::test]
async fn arbitrary_workspace_source_is_not_a_check_definition() {
    let e = Env::new();
    fs::write(
        e.workspace.path().join(SCOPE),
        "pub const RADIX: u32 = 10;\npub const WIDTH: usize = 2;\n#[test] fn fake() {}",
    )
    .unwrap();
    assert!(e.open(e.binding()).await.is_err());
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[ignore = "requires Full sandbox and a native offline Rust toolchain"]
async fn real_managed_target_resumes_only_after_explicit_rebind_and_repair() {
    let e = Env::new();
    let mut previous = None;
    for (round, width) in [(1, 3), (2, 2)] {
        fs::write(
            e.workspace.path().join(SCOPE),
            format!("pub const RADIX: u32 = 10;\npub const WIDTH: usize = {width};\n"),
        )
        .unwrap();
        fs::write(
            e.workspace.path().join("build.rs"),
            "compile_error!(\"workspace build scripts must not run\");",
        )
        .unwrap();
        let h = e.open(e.binding()).await.unwrap();
        let req = if round == 1 {
            e.create(h.client()).await
        } else {
            let saved = view(h.client()).await;
            let goal = saved.goal.unwrap();
            assert_eq!(previous.as_ref(), Some(&goal.key));
            assert_eq!(goal.state, GoalState::Paused);
            assert!(goal.initial_input_committed);
            assert_eq!(e.gate.count.load(Ordering::SeqCst), 1);
            Start {
                key: goal.key,
                version: saved.version,
            }
        };
        e.gate.release.notify_one();
        let mut stream = h.client().drive_stream(req).unwrap();
        tokio::time::timeout(Duration::from_secs(115), async {
            while stream.next().await.unwrap().is_some() {}
        })
        .await
        .unwrap();
        drop(stream);
        let goal = view(h.client()).await.goal.unwrap();
        assert_eq!(goal.rounds, round);
        previous = Some(goal.key.clone());
        assert_eq!(e.gate.count.load(Ordering::SeqCst), u64::from(round));
        assert!(h.drained());
        if width == 2 {
            assert_eq!(goal.state, GoalState::Completed);
        } else {
            assert_eq!(goal.state, GoalState::Paused);
            assert_eq!(
                goal.last.unwrap().reason,
                elfin_driver::domain::Reason::NoStep
            );
            assert!(goal.failure.is_some());
        }
        h.close().await;
    }
}

fn provider_config() -> serde_json::Value {
    json!({
        "providers":{"oai":{"api":"openai-completions","base_url":"http://mock.local/v1"}},
        "models":{"m":{"id":"gpt-4o","provider":"oai","cost":{"input":1.0,"output":1.0,"cache_read":0.0,"cache_write":0.0}}},"default_model":"m"
    })
}

struct RepairTape(AtomicU64);
#[async_trait::async_trait]
impl elfin_provider::HttpTransport for RepairTape {
    async fn send(
        &self,
        _: elfin_provider::HttpRequest,
    ) -> elfin_provider::Result<elfin_provider::HttpResponse> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        assert!(n < 3, "unexpected replay");
        let delta = if n == 1 {
            json!({"role":"assistant","tool_calls":[{"index":0,"id":"repair-once","type":"function","function":{"name":"set_fixture","arguments":json!({"radix":10,"width":2}).to_string()}}]})
        } else {
            json!({"role":"assistant","content":"check fixture"})
        };
        let message = json!({"id":format!("m{n}"),"choices":[{"index":0,"delta":delta}]});
        let stop = if n == 1 { "tool_calls" } else { "stop" };
        let done = json!({"id":format!("m{n}"),"choices":[{"index":0,"delta":{},"finish_reason":stop}],"usage":{"prompt_tokens":20,"completion_tokens":5}});
        let body = format!("data: {message}\n\ndata: {done}\n\ndata: [DONE]\n\n");
        Ok(elfin_provider::HttpResponse {
            status: 200,
            headers: [("content-type".into(), "text/event-stream".into())].into(),
            body: Box::pin(futures_util::stream::iter([Ok(bytes::Bytes::from(body))])),
        })
    }
}

#[tokio::test]
#[ignore = "requires full process accounting and offline native Rust"]
async fn one_drive_two_checks_one_real_repair() {
    let e = Env::new();
    let mut b = e.binding();
    let root = e.workspace.path().join("private");
    b.workspace = root.clone();
    let transport = Arc::new(RepairTape(AtomicU64::new(0)));
    let h = IsolatedDriver::open_repair_probe(
        b,
        ProviderPlugin::with_transport(transport.clone()),
        provider_config(),
        10,
        3,
    )
    .await
    .unwrap();
    let req = e.create(h.client()).await;
    let mut stream = h.client().drive_stream(req).unwrap();
    let mut phases = Vec::new();
    let mut starts = 0;
    tokio::time::timeout(Duration::from_secs(115), async {
        while let Some(event) = stream.next().await.unwrap() {
            match event {
                DriverEvent::Started { .. } => starts += 1,
                DriverEvent::RoundSettled { goal, .. } => {
                    eprintln!(
                        "settled {:?} {:?}",
                        goal.state,
                        goal.last.as_ref().map(|v| v.reason)
                    );
                    phases.push(goal.state.phase());
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    let goal = view(h.client()).await.goal.unwrap();
    assert_eq!(starts, 1);
    assert_eq!(phases, [Phase::Ready, Phase::Completed]);
    assert_eq!(goal.rounds, 2);
    assert_eq!(goal.consumed.tools, 1);
    let record = JsonlSessionStore::open(&e.binding().session)
        .unwrap()
        .load(ID)
        .unwrap()
        .unwrap();
    assert_eq!(record.messages.iter().filter(|m|matches!(m,Message::User{synthetic:false,content,..} if content==&vec![elfin_ir::UserContent::text("goal")])).count(),1);
    assert!(goal.initial_input_committed);
    assert_eq!(transport.0.load(Ordering::SeqCst), 3);
    assert_eq!(
        fs::read_to_string(root.join(SCOPE)).unwrap(),
        "pub const RADIX: u32 = 10;\npub const WIDTH: usize = 2;\n"
    );
    assert!(h.drained());
    h.close().await;
}

fn ordinary(root: &Path) -> Result<elfin_tools::ToolsService, elfin_tools::ToolsError> {
    elfin_tools::ToolsService::new(elfin_tools::ToolsPluginConfig {
        workspace_root: Some(root.display().to_string()),
        enable_write: true,
        ..Default::default()
    })
}

#[tokio::test]
async fn ordinary_snapshots_and_live_grants_exclude_controlled_owners_both_ways() {
    let e = Env::new();
    let other = TempDir::new("unrelated");
    let service = ordinary(e.workspace.path()).unwrap();
    let outstanding = service.sandbox();
    drop(service);
    assert!(e.open(e.binding()).await.is_err());
    drop(outstanding);
    let service = ordinary(other.path()).unwrap();
    service
        .grant_extra_root(&e.workspace.path().join("src"), true)
        .unwrap();
    assert!(e.open(e.binding()).await.is_err());
    drop(service);
    let h = e.open(e.binding()).await.unwrap();
    assert!(ordinary(e.workspace.path()).is_err());
    assert!(ordinary(&e.workspace.path().join("src/..")).is_err());
    assert!(ordinary(&e.workspace.path().join("src")).is_err());
    let disjoint = ordinary(other.path()).unwrap();
    assert!(disjoint.grant_extra_root(e.workspace.path(), true).is_err());
    let snapshot = elfin_tools::WorkspaceSandbox::new(e.workspace.path()).unwrap();
    let prior = disjoint.sandbox();
    assert!(disjoint.restore_access_roots(&snapshot, &[], &[]).is_err());
    assert!(Arc::ptr_eq(&prior, &disjoint.sandbox()));
    assert!(disjoint.set_access_posture(true, true, true).is_err());
    assert!(!disjoint.config().host_full_access);
    assert_eq!(h.close().await, Handoff::Released);
    assert!(ordinary(e.workspace.path()).is_ok());
}

#[tokio::test]
async fn only_the_separate_operator_can_abandon_an_unverified_attempt() {
    let e = Env::new();
    let h = e.open(e.binding()).await.unwrap();
    let start = e.create(h.client()).await;
    let stream = h.client().drive_stream(start).unwrap();
    entered(&e.gate).await;
    h.revoke();
    super::faults::failed(stream).await;
    let saved = view(h.client()).await;
    let goal = saved.goal.unwrap();
    let mut req = Abandon {
        key: goal.key.clone(),
        attempt: goal.state.pending().unwrap().attempt,
        version: saved.version,
        confirmed: true,
        reason: "cost unavailable".into(),
    };
    assert!(h.client().abandon(req.clone()).await.is_err());
    assert_eq!(h.close().await, Handoff::Retained);
    assert!(ordinary(e.workspace.path()).is_err());
    assert!(ordinary(e.workspace.path().parent().unwrap()).is_err());
    let other = Env::new();
    let mut same_dir = other.binding();
    same_dir.workspace = e.workspace.path().into();
    assert!(other.open(same_dir).await.is_err());
    let op = IsolatedDriver::open_maintenance(
        e.binding(),
        ProviderPlugin::with_transport(e.gate.clone()),
        provider_config(),
    )
    .await
    .unwrap();
    if let Ok(s) = op.client().drive_stream(Start {
        key: req.key.clone(),
        version: req.version,
    }) {
        super::faults::failed(s).await;
    }
    // Selecting an orphan first persists Blocked and requires a fresh confirmation.
    assert!(op.client().abandon(req.clone()).await.is_err());
    let blocked = view(op.client()).await.goal.unwrap();
    assert_eq!(blocked.state.phase(), Phase::Blocked);
    req.key = blocked.key;
    req.confirmed = false;
    assert!(op.client().abandon(req.clone()).await.is_err());
    req.confirmed = true;
    let final_goal = op.client().abandon(req).await.unwrap().goal.unwrap();
    assert_eq!(final_goal.state.phase(), Phase::Abandoned);
    assert_eq!(op.close().await, Handoff::Retained);
    let reopened = e.open(e.binding()).await.unwrap();
    super::faults::failed(
        reopened
            .client()
            .drive_stream(Start {
                key: final_goal.key,
                version: saved.version,
            })
            .unwrap(),
    )
    .await;
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 1);
    reopened.close().await;
}

#[tokio::test]
#[ignore = "requires full process accounting and offline native Rust"]
async fn identical_real_failure_stops_at_threshold_without_third_run() {
    let e = Env::new();
    let mut b = e.binding();
    b.workspace = e.workspace.path().join("no-progress");
    b.definition.limits.rounds = 4;
    let definition = b.definition.clone();
    let h = IsolatedDriver::open_repair_probe(
        b,
        ProviderPlugin::with_transport(e.gate.clone()),
        provider_config(),
        10,
        3,
    )
    .await
    .unwrap();
    let v = view(h.client()).await;
    let created = h
        .client()
        .create(Create {
            session_id: ID.into(),
            instance: v.instance,
            version: v.version,
            replace: None,
            definition,
        })
        .await
        .unwrap();
    let mut stream = h
        .client()
        .drive_stream(Start {
            key: created.goal.unwrap().key,
            version: created.version,
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(115), async {
        let release = async {
            for _ in 0..2 {
                e.gate.entered.notified().await;
                e.gate.release.notify_one();
            }
        };
        let read = async { while stream.next().await.unwrap().is_some() {} };
        tokio::join!(release, read);
    })
    .await
    .unwrap();
    let goal = view(h.client()).await.goal.unwrap();
    assert_eq!(goal.state, GoalState::Paused);
    assert_eq!(
        goal.last.unwrap().reason,
        elfin_driver::domain::Reason::NoProgress
    );
    assert_eq!(goal.no_progress, 2);
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 2);
    h.close().await;
}

#[tokio::test]
async fn changed_scope_and_existing_worktree_are_never_repair_targets() {
    let e = Env::new();
    let mut b = e.binding();
    b.definition.scope = "other".into();
    assert!(e.open(b).await.is_err());
    assert!(IsolatedDriver::open_repair_probe(
        e.binding(),
        ProviderPlugin::with_transport(e.gate.clone()),
        provider_config(),
        10,
        3
    )
    .await
    .is_err());
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn confirmed_exit_allows_rebinding_after_guard_release() {
    let e = Env::new();
    let lease = elfin_tools::WorkspaceLease::exclusive(e.workspace.path()).unwrap();
    lease.begin_work().unwrap();
    assert!(ordinary(e.workspace.path()).is_err());
    lease.confirm_exit().unwrap();
    drop(lease);
    let h = e.open(e.binding()).await.unwrap();
    assert!(h.drained());
    h.close().await;
}

#[tokio::test]
async fn provisioning_never_writes_under_an_outstanding_ordinary_grant() {
    let e = Env::new();
    let ordinary = ordinary(e.workspace.path()).unwrap();
    let mut b = e.binding();
    let target = e.workspace.path().join("new-fixture");
    b.workspace = target.clone();
    assert!(IsolatedDriver::open_repair_probe(
        b,
        ProviderPlugin::with_transport(e.gate.clone()),
        provider_config(),
        10,
        3
    )
    .await
    .is_err());
    assert!(!target.exists());
    drop(ordinary);
}

#[tokio::test]
#[ignore = "requires full process accounting and offline native Rust"]
async fn interrupted_check_cannot_hand_off_a_workspace_without_an_exit_receipt() {
    for revoke in [false, true] {
        let e = Env::new();
        let h = e.open(e.binding()).await.unwrap();
        let req = e.create(h.client()).await;
        e.gate.release.notify_one();
        let mut stream = h.client().drive_stream(req).unwrap();
        let marker = e.workspace.path().join(".elfin-drive.unconfirmed");
        tokio::time::timeout(Duration::from_secs(35), async {
            loop {
                if marker.exists()
                    && fs::read_dir(e.build.path())
                        .unwrap()
                        .flatten()
                        .any(|d| d.path().join("Cargo.toml").exists())
                {
                    break;
                }
                tokio::select! {
                    r=stream.next()=>assert!(r.unwrap().is_some()),
                    _=tokio::time::sleep(Duration::from_millis(10))=>{}
                }
            }
        })
        .await
        .unwrap();
        if revoke {
            h.revoke();
        }
        drop(stream);
        assert_eq!(h.close().await, Handoff::Quarantined);
        assert!(marker.is_file());
        assert!(ordinary(e.workspace.path()).is_err());
        assert!(e.open(e.binding()).await.is_err());
        let db = JsonlSessionStore::open(&e.binding().session).unwrap();
        assert!(current(&db).pending().is_some());
        assert_eq!(e.gate.count.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn maintenance_reconciles_an_orphan_once_before_release() {
    let e = Env::new();
    let h = e.open(e.binding()).await.unwrap();
    let start = e.create(h.client()).await;
    let db = JsonlSessionStore::open(&e.binding().session).unwrap();
    let pending = begin(&db, &current(&db));
    let attempt = pending.pending().unwrap().attempt;
    let proof = Verification {
        attempt,
        version: start.version,
        quiescent: true,
        history_and_effects_verified: true,
        executed: false,
        facts: Facts {
            input: Input::NotSubmitted,
            cost_complete: true,
            usage: Usage::default(),
        },
    };

    let mut req = Reconcile {
        key: pending.key().clone(),
        confirmed: true,
        verification: proof,
    };
    assert!(h.client().reconcile(req.clone()).await.is_err());
    assert_eq!(h.close().await, Handoff::Retained);
    let op = IsolatedDriver::open_maintenance(
        e.binding(),
        ProviderPlugin::with_transport(e.gate.clone()),
        provider_config(),
    )
    .await
    .unwrap();
    assert!(op.client().reconcile(req.clone()).await.is_err());
    let blocked = current(&db);
    assert_eq!(blocked.phase(), Phase::Blocked);
    req.key = blocked.key().clone();
    let saved = op.client().reconcile(req.clone()).await.unwrap();
    assert_eq!(saved.goal, op.client().reconcile(req).await.unwrap().goal);
    assert_eq!(current(&db).phase(), Phase::Paused);
    assert_eq!(op.close().await, Handoff::Released);
    assert!(ordinary(e.workspace.path()).is_ok());
    assert_eq!(e.gate.count.load(Ordering::SeqCst), 0);
}
