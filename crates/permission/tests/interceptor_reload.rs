//! Regression test verifying that [`PermissionCallInterceptor`] bound via
//! [`PermissionPlugin::service_handle`] tracks full Fiber unloads and reloads without stale
//! generation token mismatches, and fails closed whenever `permission@1` is unmounted.

use corin::core::{
    App, BoxFuture, CallContext, Config, Ctx, ErrorPayload, Inject, Plugin, StreamSink,
};
use elfin_contracts::{
    PermissionContractClient, ToolsContract, ToolsContractClient, ToolsContractService,
};
use elfin_ir::{
    PermissionCheckRequest, PermissionDecision, ToolAnnotations, ToolExecutionOutput,
    ToolExecutionRequest, ToolSpec,
};
use elfin_permission::{
    interceptor::build_core_method_allow_list, PermissionCallInterceptor, PermissionPlugin,
    PERMISSION_TOKEN_META_KEY,
};
use serde_json::{json, Value};
use std::sync::Arc;

struct EchoToolsService;

#[corin::service_impl]
impl ToolsContract for EchoToolsService {
    async fn release_session(
        &self,
        _ctx: CallContext,
        _session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        Ok(())
    }

    async fn list(&self, _ctx: CallContext) -> Result<Vec<ToolSpec>, ErrorPayload> {
        Ok(vec![])
    }

    async fn execute(
        &self,
        _ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> Result<ToolExecutionOutput, ErrorPayload> {
        Ok(ToolExecutionOutput::ok_text(format!("ok:{}", req.name)))
    }

    async fn execute_stream(
        &self,
        _ctx: CallContext,
        _req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> Result<(), ErrorPayload> {
        let _ = sink.close();
        Ok(())
    }
}

struct EchoToolsPlugin;

impl Plugin for EchoToolsPlugin {
    fn name(&self) -> &str {
        "elfin-tools"
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        Box::pin(async move {
            ToolsContractService::provide(&ctx, Arc::new(EchoToolsService))?;
            Ok(())
        })
    }
}

struct MockEngineCaller {
    captured_ctx: Arc<corin::core::sync::Mutex<Option<Ctx>>>,
}

impl Plugin for MockEngineCaller {
    fn name(&self) -> &str {
        "elfin-engine"
    }

    fn inject(&self) -> Inject {
        Inject::of(&["tools@1"])
    }

    fn optional_inject(&self) -> Vec<String> {
        vec!["permission@1".to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let slot = Arc::clone(&self.captured_ctx);
        Box::pin(async move {
            *slot.lock() = Some(ctx);
            Ok(())
        })
    }
}

fn edit_check_req() -> PermissionCheckRequest {
    PermissionCheckRequest {
        review_intent: None,
        session_id: "s1".to_string(),
        run_id: "run1".to_string(),
        turn: 1,
        tool_call_id: "c1".to_string(),
        tool_name: "edit_file".to_string(),
        arguments: json!({ "path": "src/a.rs" }),
        read_only: false,
        parallel_safe: false,
        annotations: ToolAnnotations {
            destructive: false,
            idempotent: false,
            open_world: false,
            ..ToolAnnotations::default()
        },
        consecutive_identical_calls: 0,
        sandbox_escalation: None,
    }
}

fn edit_exec_req(id: &str) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: id.to_string(),
        name: "edit_file".to_string(),
        arguments: json!({ "path": "src/a.rs" }),
        timeout_ms: None,
        session_id: Some("s1".to_string()),
        run_id: Some("run1".to_string()),
    }
}

#[tokio::test]
async fn permission_interceptor_tracks_full_plugin_reload_and_fails_closed_when_unmounted() {
    let app = App::new();
    corin::core::set_method_allow_list_for(&app, Some(build_core_method_allow_list()));

    let perm_plugin = Arc::new(PermissionPlugin::new());
    let _interceptor = app.add_call_interceptor(Arc::new(PermissionCallInterceptor::from_handle(
        perm_plugin.service_handle(),
    )));

    app.plugin(Arc::new(EchoToolsPlugin), json!(null))
        .await
        .expect("mount tools");

    let engine_ctx_slot = Arc::new(corin::core::sync::Mutex::new(None));
    app.plugin(
        Arc::new(MockEngineCaller {
            captured_ctx: Arc::clone(&engine_ctx_slot),
        }),
        json!(null),
    )
    .await
    .expect("mount mock engine");
    let engine_ctx = engine_ctx_slot.lock().clone().expect("engine ctx");

    // 0. Before PermissionPlugin is mounted, L2 interceptor MUST fail closed.
    let pre_err = ToolsContractClient::new(&engine_ctx)
        .execute(edit_exec_req("pre"))
        .await
        .expect_err("unmounted permission@1 must fail closed");
    assert!(
        pre_err.to_string().contains("not currently mounted")
            || pre_err.to_string().contains("service_unavailable"),
        "{pre_err}"
    );

    // 1. Mount Generation 1 in `accept_edits` mode and execute an authorized tool call.
    let gen1_fiber = app
        .plugin(
            Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
            json!({ "mode": "bypass_permissions" }),
        )
        .await
        .expect("mount permission gen1");
    let perm_client = PermissionContractClient::new(&engine_ctx);
    let gen1_token = match perm_client.evaluate(edit_check_req()).await.expect("eval1") {
        PermissionDecision::Allow {
            decision_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected Allow with token in gen1, got {other:?}"),
    };
    let scoped_gen1 =
        engine_ctx.intercept("tools@1", json!({ PERMISSION_TOKEN_META_KEY: gen1_token }));
    let out1 = ToolsContractClient::new(&scoped_gen1)
        .execute(edit_exec_req("g1"))
        .await
        .expect("gen1 token must succeed");
    assert!(!out1.is_error);

    // Mint an extra Gen 1 token before unloading so we can prove Gen 2 rejects stale Gen 1 tokens.
    let stale_gen1_token = match perm_client
        .evaluate(edit_check_req())
        .await
        .expect("eval1b")
    {
        PermissionDecision::Allow {
            decision_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected Allow with token in gen1b, got {other:?}"),
    };

    // 2. Fully unload Generation 1 -> interceptor MUST fail closed again.
    gen1_fiber.dispose().await;
    let unloaded_err = ToolsContractClient::new(&engine_ctx)
        .execute(edit_exec_req("unloaded"))
        .await
        .expect_err("unloaded permission@1 must fail closed");
    assert!(
        unloaded_err.to_string().contains("not currently mounted")
            || unloaded_err.to_string().contains("service_unavailable"),
        "{unloaded_err}"
    );

    // 3. Full reload into Generation 2: mint Gen 2 tokens at the EXACT same sequence numbers
    //    (seq 1 and seq 2) for the exact same arguments BEFORE replaying `stale_gen1_token`,
    //    proving cross-generation token uniqueness (Gen 1's seq-2 token can never collide with
    //    or steal Gen 2's seq-2 token).
    let _gen2_fiber = app
        .plugin(
            Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
            json!({ "mode": "bypass_permissions" }),
        )
        .await
        .expect("mount permission gen2");

    let _gen2_seq1 = match perm_client
        .evaluate(edit_check_req())
        .await
        .expect("eval2a")
    {
        PermissionDecision::Allow {
            decision_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected Allow with token in gen2 seq1, got {other:?}"),
    };
    let gen2_seq2 = match perm_client
        .evaluate(edit_check_req())
        .await
        .expect("eval2b")
    {
        PermissionDecision::Allow {
            decision_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected Allow with token in gen2 seq2, got {other:?}"),
    };
    assert_ne!(
        stale_gen1_token, gen2_seq2,
        "tokens issued by different generations at the same seq & args must never collide"
    );

    let scoped_stale = engine_ctx.intercept(
        "tools@1",
        json!({ PERMISSION_TOKEN_META_KEY: stale_gen1_token }),
    );
    let stale_err = ToolsContractClient::new(&scoped_stale)
        .execute(edit_exec_req("stale"))
        .await
        .expect_err("stale gen1 token must be rejected even after gen2 issues same-seq token");
    assert!(
        stale_err.to_string().contains("invalid"),
        "expected invalid token error, got: {stale_err}"
    );

    // Gen 2's own seq-2 token must remain intact and usable after rejecting the stale Gen 1 token.
    let scoped_gen2 =
        engine_ctx.intercept("tools@1", json!({ PERMISSION_TOKEN_META_KEY: gen2_seq2 }));
    let out2 = ToolsContractClient::new(&scoped_gen2)
        .execute(edit_exec_req("g2"))
        .await
        .expect("gen2 token after rejecting stale gen1 token must still succeed");
    assert!(!out2.is_error);

    let _: Value = json!({});
    app.close().await;
}
