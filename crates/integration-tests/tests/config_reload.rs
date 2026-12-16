use corin::core::App;
use elfin_context::{ContextPlugin, ContextPluginConfig};
use elfin_engine::{EnginePlugin, EnginePluginConfig};
use elfin_provider::ProviderPlugin;
use serde_json::{json, Value};
use std::sync::Arc;

#[tokio::test]
async fn removal_restores_typed_defaults_and_explicit_null_clears_options_in_place() {
    let app = App::new();
    app.plugin(Arc::new(ProviderPlugin::new()), Value::Null)
        .await
        .unwrap();
    let engine = Arc::new(EnginePlugin::new());
    let fiber = app.plugin(engine.clone(), json!({
        "max_parallel_tools":3, "default_budget":{"max_turns":3}, "default_tool_timeout_ms":500
    })).await.unwrap();
    let service = engine.service().unwrap();
    fiber
        .update(json!({"default_tool_timeout_ms":null}))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&service, &engine.service().unwrap()));
    let cfg = service.config();
    assert_eq!(
        cfg.max_parallel_tools,
        EnginePluginConfig::default().max_parallel_tools
    );
    assert_eq!(cfg.default_budget.max_turns, None);
    assert_eq!(cfg.default_tool_timeout_ms, None);
    fiber.update(json!({})).await.unwrap();
    assert_eq!(
        service.config().default_tool_timeout_ms,
        EnginePluginConfig::default().default_tool_timeout_ms
    );
    assert!(fiber
        .update(json!({"max_parallel_tools":null}))
        .await
        .is_err());
    assert_eq!(fiber.config(), json!({}));

    let context = Arc::new(ContextPlugin::new());
    let fiber = app
        .plugin(context.clone(), json!({"auto_summarize":false}))
        .await
        .unwrap();
    let service = context.service().unwrap();
    fiber
        .update(json!({"max_summary_tokens":null}))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&service, &context.service().unwrap()));
    assert!(service.config().auto_summarize);
    assert_eq!(service.config().max_summary_tokens, None);
    fiber.update(json!({})).await.unwrap();
    assert_eq!(
        service.config().max_summary_tokens,
        ContextPluginConfig::default().max_summary_tokens
    );
    app.close().await;
}
