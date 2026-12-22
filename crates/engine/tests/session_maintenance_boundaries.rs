mod common;

use common::{allow_all_cfg, mount_engine, openai_text_tape, provider_cfg_oai, Latch};
use corin::core::{App, BoxFuture, CallContext, Config, Ctx, ErrorPayload, Plugin};
use elfin_contracts::{PermissionContract, PermissionContractService};
use elfin_engine::{
    ContextPolicy, ContextView, EngineErrorKind, EnginePlugin, EngineResult, PreparedContext,
    RunRequest, SessionSlotState,
};
use elfin_ir::{
    ClearSessionRulesRequest, CompactionCheckpoint, CompactionDecision, Context, GrantRuleRequest,
    PermissionCheckRequest, PermissionDecision, PermissionMode, PermissionRuleSummary,
    PERMISSION_SERVICE_KEY,
};
use elfin_provider::{ProviderPlugin, TapeReplayTransport};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

struct MockPermissionService {
    cleared_sessions: Mutex<Vec<String>>,
    entered_clear: Latch,
    release_clear: Latch,
    fail_clear: AtomicBool,
}

impl MockPermissionService {
    fn new(block_clear: bool) -> Self {
        let release_clear = Latch::default();
        if !block_clear {
            release_clear.open();
        }
        Self {
            cleared_sessions: Mutex::new(Vec::new()),
            entered_clear: Latch::default(),
            release_clear,
            fail_clear: AtomicBool::new(false),
        }
    }
}

#[corin::service_impl]
impl PermissionContract for MockPermissionService {
    async fn evaluate(
        &self,
        _ctx: CallContext,
        _req: PermissionCheckRequest,
    ) -> std::result::Result<PermissionDecision, ErrorPayload> {
        Ok(PermissionDecision::Allow {
            rule_id: None,
            decision_token: None,
        })
    }

    async fn get_mode(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<PermissionMode, ErrorPayload> {
        Ok(PermissionMode::Auto)
    }

    async fn set_mode(
        &self,
        _ctx: CallContext,
        mode: PermissionMode,
    ) -> std::result::Result<PermissionMode, ErrorPayload> {
        Ok(mode)
    }

    async fn cycle_mode(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<PermissionMode, ErrorPayload> {
        Ok(PermissionMode::Auto)
    }

    async fn grant_rule(
        &self,
        _ctx: CallContext,
        _req: GrantRuleRequest,
    ) -> std::result::Result<String, ErrorPayload> {
        Ok("r1".into())
    }

    async fn clear_session_rules(
        &self,
        _ctx: CallContext,
        req: ClearSessionRulesRequest,
    ) -> std::result::Result<bool, ErrorPayload> {
        self.entered_clear.open();
        self.release_clear.wait().await;
        if self.fail_clear.load(Ordering::SeqCst) {
            return Err(ErrorPayload::new("permission store write failed")
                .with_code("permission.clear_failed")
                .with_category("internal")
                .with_certainty("unknown")
                .with_retry("unknown"));
        }
        self.cleared_sessions
            .lock()
            .unwrap()
            .push(req.session_id.clone());
        Ok(true)
    }

    async fn list_rules(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<Vec<PermissionRuleSummary>, ErrorPayload> {
        Ok(Vec::new())
    }

    async fn audit_status(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<elfin_ir::PermissionAuditStatus, ErrorPayload> {
        Ok(elfin_ir::PermissionAuditStatus::default())
    }
}

struct MockPermissionPlugin(Arc<MockPermissionService>);

impl Plugin for MockPermissionPlugin {
    fn name(&self) -> &str {
        "mock-permission"
    }

    fn provision(&self) -> Vec<String> {
        vec![PERMISSION_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.0);
        Box::pin(async move {
            PermissionContractService::provide(&ctx, svc)?;
            Ok(())
        })
    }
}

struct SharedBlockingCompactPolicy {
    entered: Arc<Latch>,
    release: Arc<Latch>,
}

impl ContextPolicy for SharedBlockingCompactPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<PreparedContext>> {
        let context = Context {
            system_prompt: view.system_prompt.map(str::to_string),
            messages: view.messages.to_vec(),
            tools: view.tools.to_vec(),
            tool_choice: view.tool_choice.cloned(),
        };
        Box::pin(async move {
            Ok(PreparedContext {
                context,
                decision: CompactionDecision::default(),
                new_checkpoint: None,
                summarizer_usage: None,
            })
        })
    }

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        _attempt: u32,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        let context = Context {
            system_prompt: view.system_prompt.map(str::to_string),
            messages: view.messages.to_vec(),
            tools: view.tools.to_vec(),
            tool_choice: view.tool_choice.cloned(),
        };
        let covered_until = view.messages.len();
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            entered.open();
            release.wait().await;
            Ok(Some(PreparedContext {
                context,
                decision: CompactionDecision {
                    tokens_before: 100,
                    tokens_after: 20,
                    ..CompactionDecision::default()
                },
                new_checkpoint: Some(CompactionCheckpoint {
                    covered_until,
                    summary: "compacted summary".into(),
                    created_at_ms: 1,
                    pruned_until: 0,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                }),
                summarizer_usage: None,
            }))
        })
    }
}

#[tokio::test]
async fn reset_and_delete_clear_permission_rules_while_holding_maintenance_slot() {
    let app = App::new();
    let perm = Arc::new(MockPermissionService::new(true));
    app.plugin(Arc::new(MockPermissionPlugin(Arc::clone(&perm))), json!({}))
        .await
        .unwrap();
    let transport = Arc::new(TapeReplayTransport::new(vec![
        openai_text_tape("hi", "stop", 10, 5),
        openai_text_tape("again", "stop", 10, 5),
    ]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let engine = mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;

    // Seed session "s1".
    let res = engine
        .run(RunRequest::user_text("s1", "hello"), None)
        .await
        .unwrap();
    assert_eq!(res.status, elfin_engine::RunStatus::Completed);

    // Start reset in background; it will pause inside permission@1::clear_session_rules.
    let eng_reset = Arc::clone(&engine);
    let reset_task = tokio::spawn(async move { eng_reset.reset_session("s1").await });
    perm.entered_clear.wait().await;

    // While permission cleanup is in flight, maintenance slot must still be held (`Resetting`).
    let snap = engine.get_session("s1").await.unwrap();
    assert_eq!(snap.slot_state, SessionSlotState::Resetting);

    let busy_run = engine.run(RunRequest::user_text("s1", "race"), None).await;
    assert_eq!(busy_run.unwrap_err().kind, EngineErrorKind::SessionBusy);

    let busy_compact = engine.compact_session("s1").await;
    assert_eq!(busy_compact.unwrap_err().kind, EngineErrorKind::SessionBusy);

    // Release permission cleanup and verify reset succeeds and recorded "s1".
    perm.release_clear.open();
    reset_task.await.unwrap().unwrap();
    assert_eq!(
        perm.cleared_sessions.lock().unwrap().as_slice(),
        &["s1".to_string()]
    );
    assert_eq!(
        engine.get_session("s1").await.unwrap().slot_state,
        SessionSlotState::Idle
    );

    // Delete also clears permission@1 session rules.
    let _ = engine.delete_session("s1").await.unwrap();
    assert_eq!(
        perm.cleared_sessions.lock().unwrap().as_slice(),
        &["s1".to_string(), "s1".to_string()]
    );

    // Failure in permission@1::clear_session_rules must fail loudly, not silently succeed.
    perm.fail_clear.store(true, Ordering::SeqCst);
    let err = engine.reset_session("s1").await.unwrap_err();
    assert_eq!(err.kind, EngineErrorKind::Protocol);
    assert!(
        err.message.contains("permission@1"),
        "expected permission@1 error, got: {}",
        err.message
    );
    // Slot must still be released after error (RAII guard).
    assert_eq!(
        engine.get_session("s1").await.unwrap().slot_state,
        SessionSlotState::Idle
    );

    app.close().await;
}

#[tokio::test]
async fn compact_session_holds_maintenance_slot_against_concurrent_ops() {
    let app = App::new();
    let transport = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
        "seed", "stop", 10, 5,
    )]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let entered = Arc::new(Latch::default());
    let release = Arc::new(Latch::default());
    let policy = Arc::new(SharedBlockingCompactPolicy {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let engine = mount_engine(
        &app,
        EnginePlugin::new().with_context_policy(policy),
        allow_all_cfg(),
    )
    .await;

    // Seed session "s-compact" with messages so manual compaction enters ContextPolicy.
    let res = engine
        .run(RunRequest::user_text("s-compact", "hello"), None)
        .await
        .unwrap();
    assert_eq!(res.status, elfin_engine::RunStatus::Completed);

    // Start manual compaction and wait until it enters ContextPolicy::on_context_overflow.
    let eng_compact = Arc::clone(&engine);
    let compact_task = tokio::spawn(async move { eng_compact.compact_session("s-compact").await });
    entered.wait().await;

    // Slot must report Resetting and reject concurrent run, compact, reset, and delete.
    let snap = engine.get_session("s-compact").await.unwrap();
    assert_eq!(snap.slot_state, SessionSlotState::Resetting);

    assert_eq!(
        engine
            .run(RunRequest::user_text("s-compact", "concurrent"), None)
            .await
            .unwrap_err()
            .kind,
        EngineErrorKind::SessionBusy
    );
    assert_eq!(
        engine.compact_session("s-compact").await.unwrap_err().kind,
        EngineErrorKind::SessionBusy
    );
    assert_eq!(
        engine.reset_session("s-compact").await.unwrap_err().kind,
        EngineErrorKind::SessionBusy
    );
    assert_eq!(
        engine.delete_session("s-compact").await.unwrap_err().kind,
        EngineErrorKind::SessionBusy
    );

    // Release compaction and verify clean completion + slot release.
    release.open();
    let msg = compact_task.await.unwrap().unwrap();
    assert!(msg.contains("compacted `s-compact`"), "got: {msg}");
    assert_eq!(
        engine.get_session("s-compact").await.unwrap().slot_state,
        SessionSlotState::Idle
    );

    app.close().await;
}
