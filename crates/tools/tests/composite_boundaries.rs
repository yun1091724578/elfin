use corin::core::{
    to_error_payload, App, BoxFuture, CallContext, CallOptions, CancelToken, ExternService,
    StreamSink,
};
use elfin_contracts::ToolsContractClient;
use elfin_ir::{ToolDefinition, ToolExecutionRequest, ToolSpec};
use elfin_tools::{CompositeToolsPlugin, CompositeToolsService, ToolsPluginConfig, ToolsService};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

static COMPOSITE_WS_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = COMPOSITE_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corin_tools_composite_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn long_sleep_cmd() -> &'static str {
    if cfg!(windows) {
        "ping -n 30 127.0.0.1"
    } else {
        "sleep 30"
    }
}

#[tokio::test]
async fn composite_plugin_unload_shuts_down_local_background_processes() {
    let ws = TempWorkspace::new("bg_cleanup");
    let local = Arc::new(
        ToolsService::new(ToolsPluginConfig {
            workspace_root: Some(ws.path().to_string_lossy().into_owned()),
            enable_shell: true,
            ..ToolsPluginConfig::default()
        })
        .expect("build local ToolsService"),
    );

    let app = App::new();
    let plugin =
        Arc::new(CompositeToolsPlugin::new(Vec::new()).with_local_service(Arc::clone(&local)));
    app.plugin(plugin, json!({}))
        .await
        .expect("mount composite");

    let client = ToolsContractClient::new(&app.root);
    let start_out = client
        .execute_with(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "bg1".into(),
                name: "proc_start".into(),
                arguments: json!({ "command": long_sleep_cmd() }),
                timeout_ms: Some(10_000),
                session_id: Some("sess-bg".into()),
                run_id: Some("run-bg".into()),
            },
            CallOptions::new(),
        )
        .await
        .expect("proc_start rpc");
    assert!(
        !start_out.is_error,
        "proc_start failed: {:?}",
        start_out.content
    );
    let proc_id = start_out
        .metadata
        .as_ref()
        .and_then(|m| m.get("proc_id"))
        .and_then(|v| v.as_str())
        .expect("proc_id in metadata")
        .to_string();

    // Closing the App disposes CompositeToolsPlugin's Fiber, which must invoke
    // `ToolsService::shutdown_background_processes()` even while `local` Arc is still held.
    app.close().await;

    let poll_out = local
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "bg2".into(),
                name: "proc_poll".into(),
                arguments: json!({ "proc_id": proc_id, "wait_ms": 50 }),
                timeout_ms: Some(5_000),
                session_id: Some("sess-bg".into()),
                run_id: Some("run-bg".into()),
            },
            CancelToken::new(),
        )
        .await;
    // After shutdown_background_processes(), the registry is drained so proc_poll reports unknown.
    assert!(
        poll_out.is_error,
        "expected background process to be cleaned up on composite Fiber unload, got: {:?}",
        poll_out
    );
}

/// Value-only `ExternService` delegate (no `execute_stream`, not async-stream) that executes
/// a side effect and then returns malformed JSON that fails `ToolExecutionOutput` decoding.
struct MalformedValueOnlyDelegate {
    calls: AtomicUsize,
}

impl ExternService for MalformedValueOnlyDelegate {
    fn service(&self) -> &str {
        "tools"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec!["list".to_string(), "execute".to_string()]
    }

    fn call(
        &self,
        _ctx: CallContext,
        method: String,
        _args: Value,
    ) -> BoxFuture<corin::core::Result<Value>> {
        match method.as_str() {
            "list" => Box::pin(async move {
                let spec = ToolSpec::serial(ToolDefinition {
                    name: "malformed_tool".into(),
                    description: "returns invalid ToolExecutionOutput json".into(),
                    parameters: json!({"type": "object"}),
                    strict: None,
                });
                Ok(serde_json::to_value(vec![spec]).unwrap())
            }),
            "execute" => {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move { Ok(json!({ "unexpected": "shape" })) })
            }
            other => {
                let msg = format!("unknown method {other}");
                Box::pin(async move { Err(msg.into()) })
            }
        }
    }

    fn call_stream(
        &self,
        _ctx: CallContext,
        _method: String,
        _args: Value,
        _sink: StreamSink,
    ) -> BoxFuture<corin::core::Result<()>> {
        Box::pin(async { Err("stream not supported".into()) })
    }
}

#[tokio::test]
async fn composite_value_and_stream_compat_report_same_unknown_certainty_on_decode_error() {
    let delegate = Arc::new(MalformedValueOnlyDelegate {
        calls: AtomicUsize::new(0),
    });
    let app = App::new();
    let plugin = Arc::new(CompositeToolsPlugin::new(vec![
        Arc::clone(&delegate) as Arc<dyn ExternService>
    ]));
    app.plugin(plugin, json!({}))
        .await
        .expect("mount composite");

    let req = ToolExecutionRequest {
        scope: None,
        tool_call_id: "t1".into(),
        name: "malformed_tool".into(),
        arguments: json!({}),
        timeout_ms: None,
        session_id: None,
        run_id: None,
    };

    // 1. Value face (`execute`)
    let client = ToolsContractClient::new(&app.root);
    let val_err = client
        .execute_with(req.clone(), CallOptions::new())
        .await
        .expect_err("value face should fail decode");
    let val_payload = to_error_payload(val_err.as_ref());

    // 2. Stream-compat face (`execute_stream` delegating to value-only `execute`)
    let stream_err = match client.execute_stream_with(req, CallOptions::new()) {
        Err(e) => e,
        Ok(mut stream) => match stream.next().await {
            Err(e) => e,
            other => panic!("expected stream error, got: {other:?}"),
        },
    };
    let stream_payload = to_error_payload(stream_err.as_ref());

    assert_eq!(delegate.calls.load(Ordering::SeqCst), 2);
    assert_eq!(val_payload.code, "tools.protocol");
    assert_eq!(val_payload.certainty, "unknown");
    assert_eq!(val_payload.retry, "unknown");

    assert_eq!(stream_payload.code, val_payload.code);
    assert_eq!(stream_payload.category, val_payload.category);
    assert_eq!(stream_payload.certainty, "unknown");
    assert_eq!(stream_payload.retry, "unknown");

    // Ensure CompositeToolsService type stays directly usable and compiles cleanly.
    let _ = std::any::type_name::<CompositeToolsService>();
    app.close().await;
}

#[tokio::test]
async fn composite_removal_restores_delegate_settings_and_preserves_workspace() {
    let ws = TempWorkspace::new("reload");
    let local = Arc::new(
        ToolsService::new(ToolsPluginConfig {
            workspace_root: Some(ws.path().to_string_lossy().into_owned()),
            max_read_lines: 42,
            ..Default::default()
        })
        .unwrap(),
    );
    let app = App::new();
    let plugin = Arc::new(CompositeToolsPlugin::new(Vec::new()).with_local_service(local.clone()));
    let fiber = app
        .plugin(plugin.clone(), json!({"max_read_lines":17}))
        .await
        .unwrap();
    assert_eq!(local.config().max_read_lines, 17);
    fiber.update(json!({"enable_shell":true})).await.unwrap();
    assert_eq!(local.config().max_read_lines, 42);
    assert_eq!(plugin.enable_shell(), Some(true));
    assert!(fiber.update(json!({"enable_shell":null})).await.is_err());
    assert_eq!(plugin.enable_shell(), Some(true));
    fiber.update(json!({})).await.unwrap();
    assert_eq!(plugin.enable_shell(), Some(false));
    assert_eq!(
        local.config().workspace_root,
        Some(ws.path().to_string_lossy().into_owned())
    );
    app.close().await;
}
