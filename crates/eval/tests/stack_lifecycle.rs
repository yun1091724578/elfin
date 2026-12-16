//! Regression tests using real plugins, including unload windows without a host stack.
use corin::core::App;
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    EnginePlugin, EnginePluginConfig, EngineService, SessionApprovalPlugin, SessionApprovalService,
};
use elfin_ir::{SessionDeleteRequest, SessionRequest};
use elfin_permission::{ApprovalPlugin, PermissionPlugin};
use elfin_provider::ProviderPlugin;
use serde_json::{json, Value};
use std::sync::Arc;

async fn reset_and_delete(app: &App) {
    let engine = EngineContractClient::new(&app.root);
    engine
        .reset_session(SessionRequest {
            session_id: "test-session".into(),
        })
        .await
        .unwrap();
    engine
        .delete_session(SessionDeleteRequest {
            session_id: "test-session".into(),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn stateless_approval_does_not_own_rules_even_during_permission_unload() {
    let app = App::new();
    app.plugin(Arc::new(ProviderPlugin::new()), Value::Null)
        .await
        .unwrap();
    let approval = app
        .plugin(Arc::new(ApprovalPlugin::deny_all()), Value::Null)
        .await
        .unwrap();
    app.plugin(Arc::new(EnginePlugin::new()), json!({}))
        .await
        .unwrap();
    reset_and_delete(&app).await;
    let permission = app
        .plugin(Arc::new(PermissionPlugin::new()), json!({}))
        .await
        .unwrap();
    reset_and_delete(&app).await;
    permission.dispose().await;
    reset_and_delete(&app).await;
    approval.dispose().await;
    reset_and_delete(&app).await;
    app.close().await;
}

#[tokio::test]
async fn legacy_approval_is_cleared_even_when_permission_is_also_mounted() {
    let app = App::new();
    app.plugin(Arc::new(ProviderPlugin::new()), Value::Null)
        .await
        .unwrap();
    let approval = Arc::new(SessionApprovalService::new());
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(approval.clone())),
        Value::Null,
    )
    .await
    .unwrap();
    app.plugin(Arc::new(EnginePlugin::new()), json!({}))
        .await
        .unwrap();
    approval.allow_session_tool_sync("test-session", "edit_file");
    reset_and_delete(&app).await;
    assert!(!approval.is_allowed_for_session("test-session", "edit_file"));
    app.plugin(Arc::new(PermissionPlugin::new()), json!({}))
        .await
        .unwrap();
    approval.allow_session_tool_sync("test-session", "edit_file");
    reset_and_delete(&app).await;
    assert!(!approval.is_allowed_for_session("test-session", "edit_file"));
    app.close().await;
}

#[tokio::test]
async fn embedded_engine_respects_required_session_backend() {
    let app = App::new();
    let cfg = EnginePluginConfig {
        require_session_service: true,
        ..Default::default()
    };
    assert!(EngineService::with_ctx(&app.root, cfg).is_err());
    let engine = EngineService::with_ctx(&app.root, EnginePluginConfig::default()).unwrap();
    assert!(!engine.is_persistent_session_store());
    app.close().await;
}
