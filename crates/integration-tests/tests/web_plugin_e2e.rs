//! Full Corin cross-plugin E2E tests for `elfin-web` (`web@1`) wired into `CompositeToolsPlugin`,
//! L1 `MethodAllowList`, L2 `PermissionCallInterceptor`, `permission@1`, `TraceSink`, and
//! `mount_host_stack`.

use corin::core::sync::Mutex as SyncMutex;
use corin::core::{App, BoxFuture, CancelToken, ErrorPayload, TraceRecord, TraceSink};
use elfin_contracts::{
    ApprovalDecision, ApprovalProvider, PermissionContractClient, ToolsContractClient,
    WebContractClient,
};
use elfin_host::{mount_host_stack, HostSandboxSpec, HostStackConfig};
use elfin_ir::{
    ApprovalRequest, PermissionCheckRequest, PermissionDecision, PermissionMode,
    ToolExecutionRequest, ToolResultDetails, TOOLS_SERVICE_KEY, WEB_SERVICE_KEY,
};
use elfin_permission::PERMISSION_TOKEN_META_KEY;
use elfin_tools::ToolsPluginConfig;
use elfin_web::{WebFetchConfig, WebFetchMode, WebPluginConfig, WebSearchConfig, WebSearchMode};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct RecordingApprovalProvider {
    approve: bool,
    calls: AtomicUsize,
    last_req: SyncMutex<Option<ApprovalRequest>>,
}

impl RecordingApprovalProvider {
    fn new(approve: bool) -> Self {
        Self {
            approve,
            calls: AtomicUsize::new(0),
            last_req: SyncMutex::new(None),
        }
    }
}

impl ApprovalProvider for RecordingApprovalProvider {
    fn approve(
        &self,
        req: ApprovalRequest,
        _cancel: CancelToken,
    ) -> BoxFuture<std::result::Result<ApprovalDecision, ErrorPayload>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_req.lock() = Some(req);
        let decision = if self.approve {
            ApprovalDecision::Approve
        } else {
            ApprovalDecision::Deny {
                reason: "denied by test".to_string(),
            }
        };
        Box::pin(async move { Ok(decision) })
    }
}

#[derive(Default)]
struct RecordingTraceSink {
    records: SyncMutex<Vec<TraceRecord>>,
}

impl TraceSink for RecordingTraceSink {
    fn record(&self, record: TraceRecord) {
        self.records.lock().push(record);
    }
}

async fn spawn_simple_html_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body =
                    b"<html><body><h2>Elfin Web Bridge</h2><p>Hello Corin.</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn host_stack_default_mounts_zero_web_tools_preserving_eval_catalog() {
    let ws = std::env::temp_dir().join(format!("elfin-web-default-none-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&ws);

    let app = App::new();
    let handle = mount_host_stack(
        &app,
        HostStackConfig {
            workspace: Some(ws.clone()),
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::AcceptEdits,
            tools_config: Some(ToolsPluginConfig {
                enable_shell: false,
                ..Default::default()
            }),
            mount_context: false,
            ..Default::default()
        },
    )
    .await
    .expect("mount_host_stack");

    assert!(handle.web_fiber.is_none());
    assert!(app.root.get(WEB_SERVICE_KEY).is_none());
    assert!(app.root.get(TOOLS_SERVICE_KEY).is_some());

    let specs = ToolsContractClient::new(&app.root)
        .list()
        .await
        .expect("tools@1::list");
    assert!(specs.iter().all(|s| s.definition.name != "web_search"));
    assert!(specs.iter().all(|s| s.definition.name != "web_fetch"));

    app.close().await;
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn host_stack_web_tools_obey_open_world_permission_and_corin_trace_spans() {
    let (addr, server_task) = spawn_simple_html_server().await;
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let ws = std::env::temp_dir().join(format!("elfin-web-e2e-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&ws);

    let approval = Arc::new(RecordingApprovalProvider::new(true));
    let trace_sink = Arc::new(RecordingTraceSink::default());

    let app = App::new();
    app.set_trace_sink(Arc::clone(&trace_sink) as Arc<dyn TraceSink>);

    let web_cfg = WebPluginConfig {
        search: WebSearchConfig {
            mode: WebSearchMode::Auto,
            ..Default::default()
        },
        fetch: WebFetchConfig {
            mode: WebFetchMode::On,
            private_origins: vec![origin.clone()],
            http_origins: vec![origin.clone()],
            denied_origins: vec!["https://forbidden.example".to_string()],
            ..Default::default()
        },
        ..Default::default()
    };

    let handle = mount_host_stack(
        &app,
        HostStackConfig {
            workspace: Some(ws.clone()),
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::AcceptEdits,
            approval_provider: Some(Arc::clone(&approval) as Arc<dyn ApprovalProvider>),
            tools_config: Some(ToolsPluginConfig {
                enable_shell: false,
                ..Default::default()
            }),
            web_config: Some(web_cfg),
            mount_context: false,
            ..Default::default()
        },
    )
    .await
    .expect("mount_host_stack with web_config");

    assert!(handle.web_fiber.is_some());

    // 1. tools@1::list exposes web_search and web_fetch with open_world=true, read_only=true, parallel_safe=true
    let tools_client = ToolsContractClient::new(&app.root);
    let specs = tools_client.list().await.expect("list tools");
    let search_spec = specs
        .iter()
        .find(|s| s.definition.name == "web_search")
        .expect("web_search exposed");
    assert!(search_spec.read_only);
    assert!(search_spec.parallel_safe);
    assert!(search_spec.annotations.open_world);
    assert_eq!(search_spec.annotations.source.as_deref(), Some("web"));
    assert!(search_spec
        .definition
        .description
        .contains("https://mcp.exa.ai"));

    let fetch_spec = specs
        .iter()
        .find(|s| s.definition.name == "web_fetch")
        .expect("web_fetch exposed");
    assert!(fetch_spec.read_only);
    assert!(fetch_spec.parallel_safe);
    assert!(fetch_spec.annotations.open_world);
    assert_eq!(fetch_spec.annotations.source.as_deref(), Some("web"));

    // 2. permission@1 in AcceptEdits does NOT auto-allow open_world read_only tool; it calls approval@1
    //    and attaches an exact origin (scheme, host and effective port).
    let fetch_url = format!("{origin}/index.html");
    let fetch_args = json!({ "url": fetch_url, "prompt": "read heading" });
    let perm_client = PermissionContractClient::new(&app.root);
    let decision = perm_client
        .evaluate(PermissionCheckRequest {
            review_intent: None,
            session_id: "sess-1".to_string(),
            run_id: "run-1".to_string(),
            turn: 1,
            tool_call_id: "tc-1".to_string(),
            tool_name: "web_fetch".to_string(),
            arguments: fetch_args.clone(),
            read_only: fetch_spec.read_only,
            parallel_safe: fetch_spec.parallel_safe,
            annotations: fetch_spec.annotations.clone(),
            consecutive_identical_calls: 0,
            sandbox_escalation: None,
        })
        .await
        .expect("permission@1::evaluate");

    assert_eq!(
        approval.calls.load(Ordering::SeqCst),
        1,
        "open_world web_fetch must trigger approval@1 in AcceptEdits mode"
    );
    let captured_approval = approval.last_req.lock().clone().expect("approval captured");
    assert_eq!(
        captured_approval
            .suggested_rules
            .first()
            .and_then(|r| r.domain_glob.as_deref()),
        Some(origin.as_str())
    );

    let token = match decision {
        PermissionDecision::Allow { decision_token, .. } => {
            decision_token.expect("single-use decision token")
        }
        other => panic!("expected Allow after approval, got {other:?}"),
    };

    // 3. Execute web_fetch through tools@1 with decision token -> routes through CompositeToolsService
    //    -> WebToolsDelegate -> WebContractClient -> web@1 with full Corin TraceSink spans!
    let scoped_ctx = app.root.intercept(
        TOOLS_SERVICE_KEY,
        json!({ PERMISSION_TOKEN_META_KEY: token }),
    );
    let exec_out = ToolsContractClient::new(&scoped_ctx)
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "tc-1".to_string(),
            name: "web_fetch".to_string(),
            arguments: fetch_args,
            timeout_ms: Some(10_000),
            session_id: Some("sess-1".to_string()),
            run_id: Some("run-1".to_string()),
        })
        .await
        .expect("tools@1::execute web_fetch");

    assert!(!exec_out.is_error, "expected ok output: {exec_out:?}");
    let details = ToolResultDetails::from_metadata(exec_out.metadata.as_ref())
        .expect("typed ToolResultDetails::WebFetch");
    match details {
        ToolResultDetails::WebFetch {
            status, cache_hit, ..
        } => {
            assert_eq!(status, 200);
            assert!(!cache_hit);
        }
        other => panic!("expected WebFetch details, got {other:?}"),
    }

    // 4. Domain web@1 error (origin_denied) becomes recoverable ToolExecutionOutput { is_error: true }
    //    while TraceSink retains exact `web.origin_denied` error code on the web@1 span!
    let denied_out = tools_client
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "tc-2".to_string(),
            name: "web_fetch".to_string(),
            arguments: json!({ "url": "https://forbidden.example/x", "prompt": "read" }),
            timeout_ms: Some(5_000),
            session_id: Some("sess-1".to_string()),
            run_id: Some("run-1".to_string()),
        })
        .await
        .expect("domain web error translates to recoverable tool output");
    assert!(denied_out.is_error);
    assert_eq!(
        denied_out
            .metadata
            .as_ref()
            .and_then(|m| m.get("web_error_code"))
            .and_then(|v| v.as_str()),
        Some("origin_denied")
    );

    // 5. Verify TraceSink observed linked parent/child Corin spans (`tools@1.execute` -> `web@1.fetch`)
    //    and preserved exact `web.origin_denied` error code on the `web@1.fetch` span!
    let records = trace_sink.records.lock().clone();
    let web_fetch_spans: Vec<&TraceRecord> = records
        .iter()
        .filter(|r| r.name.as_ref() == "web@1.fetch")
        .collect();
    assert!(
        !web_fetch_spans.is_empty(),
        "expected web@1.fetch span in trace records, got: {:?}",
        records.iter().map(|r| r.name.as_ref()).collect::<Vec<_>>()
    );
    assert!(
        web_fetch_spans.iter().all(|r| r.parent_call_id != 0),
        "web@1.fetch invoked through CompositeToolsPlugin must inherit parent tools@1 Call Span"
    );
    assert!(
        web_fetch_spans.iter().any(|r| matches!(
            &r.outcome,
            corin::core::Outcome::Err(code) if code.as_ref() == "web.origin_denied"
        )),
        "expected web.origin_denied recorded in TraceSink"
    );

    // 6. Capabilities query works cleanly via WebContractClient
    let caps = WebContractClient::new(&app.root)
        .capabilities()
        .await
        .expect("capabilities");
    assert!(caps.search_enabled);
    assert!(caps.fetch_enabled);

    app.close().await;
    server_task.abort();
    let _ = std::fs::remove_dir_all(&ws);
}
